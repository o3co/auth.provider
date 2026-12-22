import { once } from "node:events";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { type AddressInfo, connect, createServer as createRawServer, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer, type Server, type TLSSocket } from "node:tls";
import { testTlsOptions } from "@mod/tls-options/testing";
import { afterAll, afterEach, beforeAll, expect, it, vi } from "vitest";
import { authority, destination } from "../../../test/fixtures/certificates.ts";
import { tlsOf } from "../../tls/tls.ts";
import { HelperNotStarted, type StartTlsHelper, tlsProcesses } from "../contract.ts";
import { startTlsHelper } from "../process.ts";

const untrusting = {
	host: "idp.example.test",
	servername: "idp.example.test",
	options: tlsOf({ floor: testTlsOptions }),
};
const options = { ...untrusting, options: tlsOf({ floor: testTlsOptions, ca: authority }) };
let server: Server;
let port = 0;
let serving: (socket: TLSSocket) => void = () => {};
const listening = async (s: { listen(p: number, h: string, d: () => void): unknown }) => {
	await new Promise<void>((done) => s.listen(0, "127.0.0.1", done));
	return ((s as unknown as Server).address() as AddressInfo).port;
};
beforeAll(async () => {
	server = createServer(destination, (socket) => {
		socket.on("error", () => {});
		serving(socket);
	});
	port = await listening(server);
});
afterAll(() => server.close());

/** The helpers a test started, and those over them. */
const pids: number[] = [];
const recorded: StartTlsHelper = () => {
	const helper = startTlsHelper();
	if (helper.pid !== undefined) pids.push(helper.pid);
	return helper;
};
const opened: { stop(): Promise<void> }[] = [];
const processesOver = (start: StartTlsHelper = recorded) => {
	const made = tlsProcesses({ size: 1, start });
	opened.push(made);
	return made;
};
afterEach(async () => {
	await Promise.all(opened.splice(0).map((one) => one.stop()));
	pids.length = 0;
});
const alive = (pid: number | undefined) => {
	try {
		process.kill(pid ?? 0, 0);
		return pid !== undefined;
	} catch {
		return false;
	}
};
const until = async (holds: () => boolean, ms = 3000) => {
	const end = Date.now() + ms;
	while (!holds() && Date.now() < end) await new Promise((next) => setTimeout(next, 10));
	return holds();
};
const reached = async (at = port): Promise<Socket> => {
	const socket = connect({ host: "127.0.0.1", port: at });
	await once(socket, "connect");
	return socket;
};
const errorOf = (stream: NodeJS.EventEmitter) =>
	new Promise<Error & { code?: string }>((said) => stream.once("error", said));

it("carries bytes both ways over a TLS connection made in a process of its own, ended with its stream", async () => {
	serving = (socket) => socket.once("data", (d: Buffer) => socket.end(`got ${d.toString("hex")}`));
	const stream = processesOver().over(await reached(), options);
	stream?.write(Buffer.from([0, 255, 10]));
	const said: Buffer[] = [];
	for await (const chunk of stream ?? []) said.push(chunk as Buffer);
	expect(Buffer.concat(said).toString()).toBe("got 00ff0a");
	stream?.destroy();
	expect(pids).toHaveLength(1);
	expect(await until(() => !alive(pids[0]))).toBe(true);
});

it("carries sixteen megabytes, the most an answer may hold, whole and in their order", async () => {
	const sent = Buffer.alloc(1 << 24, "0123456789abcdef-");
	serving = (socket) => socket.end(sent);
	const said: Buffer[] = [];
	for await (const chunk of processesOver().over(await reached(), options) ?? [])
		said.push(chunk as Buffer);
	expect(Buffer.concat(said).equals(sent)).toBe(true);
});

it("tells what refused the handshake, by node's own code", async () => {
	const stream = processesOver().over(await reached(), untrusting);
	if (stream === undefined) throw new Error("no place");
	expect((await errorOf(stream)).code).toBe("UNABLE_TO_VERIFY_LEAF_SIGNATURE");
	const other = { ...options, host: "other.example.test", servername: "other.example.test" };
	const second = processesOver().over(await reached(), other);
	if (second === undefined) throw new Error("no place");
	expect((await errorOf(second)).code).toBe("ERR_TLS_CERT_ALTNAME_INVALID");
});

it("trusts what this process trusts, the authorities added to it at its start among them", async () => {
	const trusting = tlsProcesses({ size: 1, start: recorded, trusted: () => [authority] });
	opened.push(trusting);
	const stream = trusting.over(await reached(), untrusting);
	serving = (socket) => socket.end("ok");
	const said: Buffer[] = [];
	for await (const chunk of stream ?? []) said.push(chunk as Buffer);
	expect(Buffer.concat(said).toString()).toBe("ok");
});

it("opens the connection by a message after the socket's own, held to the floor it was given", async () => {
	const sent: { message: object; socket: boolean }[] = [];
	const helpers = processesOver(() => {
		const helper = recorded();
		return {
			...helper,
			pid: helper.pid,
			send: (message, socket, told) => {
				sent.push({ message, socket: socket !== undefined });
				helper.send(message, socket, told);
			},
		};
	});
	const stream = helpers.over(await reached(), options);
	stream?.on("error", () => {});
	stream?.destroy();
	expect(sent).toEqual([
		{ message: { take: true }, socket: true },
		{
			message: { open: { ...options.options, host: options.host, servername: options.servername } },
			socket: false,
		},
	]);
	expect(sent[1]?.message).toMatchObject({ open: { rejectUnauthorized: true } });
});

it("gives one place at a time, back once the process is seen to end", async () => {
	const silent = createRawServer(() => {});
	const at = await listening(silent);
	const helpers = processesOver();
	const first = helpers.over(await reached(at), options);
	expect(first).toBeDefined();
	const turnedAway = await reached(at);
	expect(helpers.over(turnedAway, options)).toBeUndefined();
	expect(turnedAway.destroyed).toBe(true);
	first?.on("error", () => {});
	first?.destroy();
	const held = helpers.over(await reached(at), options);
	expect(held === undefined || !alive(pids[0])).toBe(true);
	expect(await until(() => !alive(pids[0]))).toBe(true);
	held?.destroy();
	silent.close();
});

it("fails with HelperNotStarted where no process starts, and gives the place back", async () => {
	const failing: StartTlsHelper = () => {
		throw Object.assign(new Error("spawn EAGAIN"), { code: "EAGAIN" });
	};
	const helpers = processesOver(failing);
	for (let turn = 0; turn < 2; turn++) {
		const stream = helpers.over(await reached(), options);
		if (stream === undefined) throw new Error("no place");
		expect(await errorOf(stream)).toBeInstanceOf(HelperNotStarted);
	}
	expect(await helpers.starts()).toBe(false);
});

it("tells that a process starts by starting one, ended before it answers", async () => {
	expect(await processesOver().starts()).toBe(true);
	expect(alive(pids[0])).toBe(false);
});

it("starts its process under the OpenSSL settings this one was given", async () => {
	const dir = mkdtempSync(join(tmpdir(), "openssl-"));
	const settings = join(dir, "openssl.cnf");
	writeFileSync(settings, "[ not a section");
	vi.stubEnv("OPENSSL_CONF", settings);
	expect(await processesOver().starts()).toBe(false);
	vi.unstubAllEnvs();
	expect(await processesOver().starts()).toBe(true);
	rmSync(dir, { recursive: true });
});

it("ends every process at its stop, waiting for each, and starts none after", async () => {
	const silent = createRawServer(() => {});
	const helpers = processesOver();
	const stream = helpers.over(await reached(await listening(silent)), options);
	stream?.on("error", () => {});
	expect(await until(() => alive(pids[0]))).toBe(true);
	await helpers.stop();
	expect(alive(pids[0])).toBe(false);
	expect(helpers.over(await reached(), options)).toBeUndefined();
	silent.close();
});

it("fails as a connection lost where its process ends by itself", async () => {
	const silent = createRawServer(() => {});
	const stream = processesOver().over(await reached(await listening(silent)), options);
	if (stream === undefined) throw new Error("no place");
	const failed = errorOf(stream);
	expect(await until(() => alive(pids[0]))).toBe(true);
	process.kill(pids[0] ?? 0, "SIGKILL");
	const error = await failed;
	expect(["ECONNRESET", undefined]).toContain(error.code);
	silent.close();
});
