import { type KeyObject as Key, KeyObject } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { type AddressInfo, connect, createServer as createRawServer, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer, connect as directly, type Server, type TLSSocket } from "node:tls";
import { testTlsOptions } from "@mod/tls-options/testing";
import { dns, issue, pemOf } from "@mod/x509-path/testing";
import { afterAll, afterEach, beforeAll, expect, it, vi } from "vitest";
import { authority, destination } from "../../../test/fixtures/certificates.ts";
import { peerChainOf, tlsOf } from "../../tls/tls.ts";
import { HelperGone, type StartTlsHelper, tlsProcesses } from "../contract.ts";
import { startTlsHelper, type TlsHelper } from "../process.ts";

const untrusting = {
	host: "idp.example.test",
	servername: "idp.example.test",
	options: tlsOf({ floor: testTlsOptions }),
	chain: false,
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
const recorded: StartTlsHelper = (opensslStore) => {
	const helper = startTlsHelper(opensslStore);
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
	const stream = processesOver().over(await reached(), options)?.stream;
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
	serving = (socket) => socket.once("data", () => socket.end(sent));
	const said: Buffer[] = [];
	const stream = processesOver().over(await reached(), options)?.stream;
	stream?.write("go");
	for await (const chunk of stream ?? []) said.push(chunk as Buffer);
	expect(Buffer.concat(said).equals(sent)).toBe(true);
});

it("tells what refused the handshake, by node's own code", async () => {
	const stream = processesOver().over(await reached(), untrusting)?.stream;
	if (stream === undefined) throw new Error("no place");
	expect((await errorOf(stream)).code).toBe("UNABLE_TO_VERIFY_LEAF_SIGNATURE");
	const other = { ...options, host: "other.example.test", servername: "other.example.test" };
	const second = processesOver().over(await reached(), other)?.stream;
	if (second === undefined) throw new Error("no place");
	expect((await errorOf(second)).code).toBe("ERR_TLS_CERT_ALTNAME_INVALID");
});

it("trusts what this process trusts, the authorities added to it at its start among them", async () => {
	const trusting = tlsProcesses({ size: 1, start: recorded, trusted: () => [authority] });
	opened.push(trusting);
	const stream = trusting.over(await reached(), untrusting)?.stream;
	serving = (socket) => socket.once("data", () => socket.end("ok"));
	stream?.write("go");
	const said: Buffer[] = [];
	for await (const chunk of stream ?? []) said.push(chunk as Buffer);
	expect(Buffer.concat(said).toString()).toBe("ok");
});

it("opens the connection only once the helper has the socket and this process's copy is closed, held to the floor", async () => {
	const sent: { message: object; closed: boolean }[] = [];
	const mine = await reached();
	serving = (socket) => socket.resume();
	const helpers = processesOver((opensslStore) => {
		const helper = recorded(opensslStore);
		return {
			...helper,
			pid: helper.pid,
			send: (message, socket, told) => {
				sent.push({ message, closed: mine.destroyed });
				helper.send(message, socket, told);
			},
		};
	});
	const stream = helpers.over(mine, options)?.stream;
	stream?.on("error", () => {});
	stream?.write("x".repeat(100_000));
	expect(await until(() => sent.length === 4)).toBe(true);
	const { host, servername } = options;
	expect(sent.slice(0, 2)).toEqual([
		{ message: { take: true }, closed: false },
		{ message: { open: { ...options.options, host, servername } }, closed: true },
	]);
	expect(sent[1]?.message).toMatchObject({ open: { rejectUnauthorized: true } });
	// A write is cut to what the helper's heap takes.
	expect(sent.slice(2).map((one) => Object.keys(one.message))).toEqual([["data"], ["data"]]);
});

it("leaves no connection open where its process ends before it has the socket", async () => {
	let closed = 0;
	const silent = createRawServer((socket) => {
		socket.on("error", () => {});
		socket.on("close", () => closed++);
		socket.resume();
	});
	const at = await listening(silent);
	const helpers = processesOver();
	for (let turn = 1; turn <= 3; turn++) {
		const made = helpers.over(await reached(at), options);
		made?.stream.on("error", () => {});
		made?.stream.destroy();
		await made?.ended;
		expect(await until(() => closed === turn, 1000)).toBe(true);
	}
	silent.close();
});

it("trusts OpenSSL's own store where this process does, read by the helper itself", async () => {
	const dir = mkdtempSync(join(tmpdir(), "store-"));
	const store = join(dir, "store.pem");
	writeFileSync(store, authority);
	vi.stubEnv("SSL_CERT_FILE", store);
	serving = (socket) => socket.once("data", () => socket.end("ok"));
	const helpers = tlsProcesses({ size: 1, start: recorded, trusted: () => "openssl-store" });
	opened.push(helpers);
	const said: Buffer[] = [];
	const stream = helpers.over(await reached(), untrusting)?.stream;
	stream?.write("go");
	for await (const chunk of stream ?? []) said.push(chunk as Buffer);
	expect(Buffer.concat(said).toString()).toBe("ok");
	vi.unstubAllEnvs();
	rmSync(dir, { recursive: true });
});

it("gives one place at a time, back once the process is seen to end", async () => {
	const silent = createRawServer(() => {});
	const at = await listening(silent);
	const helpers = processesOver();
	const first = helpers.over(await reached(at), options)?.stream;
	expect(first).toBeDefined();
	const turnedAway = await reached(at);
	expect(helpers.over(turnedAway, options)).toBeUndefined();
	expect(turnedAway.destroyed).toBe(true);
	first?.on("error", () => {});
	first?.destroy();
	const held = helpers.over(await reached(at), options)?.stream;
	expect(held === undefined || !alive(pids[0])).toBe(true);
	expect(await until(() => !alive(pids[0]))).toBe(true);
	held?.destroy();
	silent.close();
});

it("fails with HelperGone where no process starts, and gives the place back", async () => {
	const failing: StartTlsHelper = () => {
		throw Object.assign(new Error("spawn EAGAIN"), { code: "EAGAIN" });
	};
	const helpers = processesOver(failing);
	for (let turn = 0; turn < 2; turn++) {
		const stream = helpers.over(await reached(), options)?.stream;
		if (stream === undefined) throw new Error("no place");
		expect(await errorOf(stream)).toBeInstanceOf(HelperGone);
	}
	expect(await helpers.starts()).toBe(false);
});

it("tells that a process starts by starting one, ended before it answers, once however often asked at a time", async () => {
	const helpers = processesOver();
	expect(await Promise.all([helpers.starts(), helpers.starts()])).toEqual([true, true]);
	expect(pids.map(alive)).toEqual([false]);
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
	const stream = helpers.over(await reached(await listening(silent)), options)?.stream;
	stream?.on("error", () => {});
	expect(await until(() => alive(pids[0]))).toBe(true);
	await helpers.stop();
	expect(alive(pids[0])).toBe(false);
	expect(helpers.over(await reached(), options)).toBeUndefined();
	silent.close();
});

it("fails as a connection lost where the peer drops it before or as it is opened", async () => {
	for (const [after, how] of [
		[0, "resetAndDestroy"],
		[0, "end"],
		[60, "resetAndDestroy"],
		[60, "end"],
	] as const) {
		const dropping = createRawServer((socket) => {
			socket.on("error", () => {});
			setTimeout(() => socket[how](), after);
		});
		const stream = processesOver().over(await reached(await listening(dropping)), options)?.stream;
		if (stream === undefined) throw new Error("no place");
		expect(await errorOf(stream)).not.toBeInstanceOf(HelperGone);
		dropping.close();
	}
});

it("fails with HelperGone, telling nothing of the peer, where its process ends by itself", async () => {
	const silent = createRawServer(() => {});
	const stream = processesOver().over(await reached(await listening(silent)), options)?.stream;
	if (stream === undefined) throw new Error("no place");
	const failed = errorOf(stream);
	expect(await until(() => alive(pids[0]))).toBe(true);
	process.kill(pids[0] ?? 0, "SIGKILL");
	expect(await failed).toBeInstanceOf(HelperGone);
	silent.close();
});

/** A helper whose messages, either way, a test changes. */
const changed =
	(
		told: (message: Record<string, unknown>) => object,
		said: (message: Record<string, unknown>, say: (message: unknown) => void) => void,
	): StartTlsHelper =>
	(opensslStore) => {
		const helper = recorded(opensslStore);
		return {
			pid: helper.pid,
			kill: () => helper.kill(),
			send: (message, socket, sent) =>
				helper.send(told(message as Record<string, unknown>), socket, sent),
			on: (event: string, listener: (one?: unknown) => void) =>
				event === "message"
					? helper.on("message", (message) => said(message as Record<string, unknown>, listener))
					: helper.on(event as "exit", listener),
		} as TlsHelper;
	};
const asIs = (message: Record<string, unknown>) => message;

it("says once that the handshake is done, before a byte is written, a second handshake unsaid", async () => {
	const renegotiating = createServer({ ...destination, maxVersion: "TLSv1.2" }, (socket) => {
		socket.on("error", () => {});
		socket.once("data", () =>
			socket.renegotiate({ rejectUnauthorized: false }, () => socket.end("again")),
		);
	});
	const stream = processesOver().over(
		await reached(await listening(renegotiating)),
		options,
	)?.stream;
	if (stream === undefined) throw new Error("no place");
	let done = 0;
	stream.on("secureConnect", () => done++);
	expect(await until(() => done === 1)).toBe(true);
	stream.write("go");
	const said: Buffer[] = [];
	for await (const chunk of stream) said.push(chunk as Buffer);
	expect([Buffer.concat(said).toString(), done]).toEqual(["again", 1]);
	renegotiating.close();
});

it("gives the peer's chain where it is asked for, the one a connection of this process has", async () => {
	const root = await issue({ cn: "root", ca: true });
	const mid = await issue({ cn: "mid", by: root, ca: true });
	const leaf = await issue({ cn: "idp.example.test", by: mid, san: [dns("idp.example.test")] });
	const key = KeyObject.from(leaf.keys.privateKey) as Key;
	const chained = createServer(
		{
			cert: `${pemOf(leaf.der)}\n${pemOf(mid.der)}`,
			key: key.export({ type: "pkcs8", format: "pem" }),
		},
		(socket) => socket.on("error", () => {}),
	);
	const at = await listening(chained);
	const held = { ...options, options: tlsOf({ floor: testTlsOptions, ca: pemOf(root.der) }) };
	const mine = directly({ port: at, host: "127.0.0.1", servername: held.host, ...held.options });
	await once(mine, "secureConnect");
	const made = processesOver().over(await reached(at), { ...held, chain: true });
	if (made === undefined) throw new Error("no place");
	await once(made.stream, "secureConnect");
	expect(made.chain()).toEqual(peerChainOf(mine));
	expect(made.chain()?.sent).toHaveLength(2);
	mine.destroy();
	made.stream.destroy();
	chained.close();
});

it("gives no chain where none was asked for, nor where it is past what may cross, the connection standing", async () => {
	serving = (socket) => socket.once("data", () => socket.end("ok"));
	const bounds: unknown[] = [];
	const little = changed(
		(message) => {
			if (!message.open) return message;
			bounds.push(message.chain);
			return message.chain === undefined ? message : { ...message, chain: 10 };
		},
		(message, say) => say(message),
	);
	for (const chain of [false, true]) {
		const made = processesOver(little).over(await reached(), { ...options, chain });
		if (made === undefined) throw new Error("no place");
		await once(made.stream, "secureConnect");
		expect(() => made.chain()).toThrow();
		made.stream.write("go");
		const said: Buffer[] = [];
		for await (const chunk of made.stream) said.push(chunk as Buffer);
		expect(Buffer.concat(said).toString()).toBe("ok");
		await made.ended;
	}
	expect(bounds).toEqual([undefined, 131_072]);
});

it("takes a helper saying the handshake is done in another shape, or twice, as gone", async () => {
	serving = (socket) => socket.resume();
	const past = Buffer.alloc(131_073).toString("base64");
	for (const secure of [true, { chain: "x" }, { chain: [1] }, { chain: [past] }, undefined]) {
		const start = changed(asIs, (message, say) => {
			if (!message.secure) return say(message);
			say(secure === undefined ? message : { secure });
			if (secure === undefined) say(message);
		});
		const made = processesOver(start).over(await reached(), { ...options, chain: true });
		if (made === undefined) throw new Error("no place");
		expect(await errorOf(made.stream)).toBeInstanceOf(HelperGone);
		await made.ended;
	}
});

it("takes any other message not of the helper's shape as the helper gone, throwing nothing", async () => {
	serving = (socket) => socket.resume();
	for (const odd of [null, 5, "x", { data: 5 }, { data: null }, { taken: true }]) {
		const start = changed(asIs, (message, say) => {
			say(message);
			if (message.taken) say(odd);
		});
		const made = processesOver(start).over(await reached(), options);
		if (made === undefined) throw new Error("no place");
		expect(await errorOf(made.stream), JSON.stringify(odd)).toBeInstanceOf(HelperGone);
		await made.ended;
	}
	const silly = changed(asIs, (_message, say) => say(null));
	expect(await processesOver(silly).starts()).toBe(false);
});

it("reads nothing a peer says first until this side writes", async () => {
	serving = (socket) => {
		socket.write("first");
		socket.once("data", () => socket.end(" second"));
	};
	const crossed: string[] = [];
	const start = changed(asIs, (message, say) => {
		crossed.push(Object.keys(message)[0] ?? "");
		say(message);
	});
	const stream = processesOver(start).over(await reached(), options)?.stream;
	if (stream === undefined) throw new Error("no place");
	await once(stream, "secureConnect");
	await new Promise((later) => setTimeout(later, 150));
	expect([crossed, stream.readableLength]).toEqual([["ready", "taken", "secure"], 0]);
	stream.write("go");
	const said: Buffer[] = [];
	for await (const chunk of stream) said.push(chunk as Buffer);
	expect(Buffer.concat(said).toString()).toBe("first second");
});
