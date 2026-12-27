import { X509Certificate } from "node:crypto";
import { once } from "node:events";
import { createServer as createHttpServer, type IncomingMessage } from "node:http";
import { createServer } from "node:https";
import { type AddressInfo, connect, createServer as createRawServer, type Socket } from "node:net";
import { createServer as createTlsServer } from "node:tls";
import { policyOf, policySettings } from "@mod/outbound-policy";
import { testTlsOptions } from "@mod/tls-options/testing";
import { afterAll, afterEach, beforeAll, beforeEach, expect, it, vi } from "vitest";
import "../../contract.ts";
import { authority, destination } from "../../../test/fixtures/certificates.ts";
import type { OutboundRequest } from "../../contract.ts";
import { outboundOver, section } from "../../module.ts";
import { type TlsProcesses, tlsProcesses } from "../../tls-process/contract.ts";
import { startTlsHelper, type TlsHelper } from "../../tls-process/process.ts";
import { type How, type PeerCheck, type Route, send } from "../transport.ts";

// Every TLS connection this process opens is counted, on its way to node's own.
const here = vi.hoisted(() => ({ opened: 0 }));
vi.mock("node:tls", async (original) => {
	const real = await original<typeof import("node:tls")>();
	return {
		...real,
		connect: (...args: Parameters<typeof real.connect>) => {
			here.opened++;
			return real.connect(...args);
		},
	};
});

const listening = async (server: ReturnType<typeof createRawServer>) => {
	server.listen(0, "127.0.0.1");
	await once(server, "listening");
	return (server.address() as AddressInfo).port;
};
const api = createServer(destination, async (req, res) => {
	const body: Buffer[] = [];
	for await (const chunk of req) body.push(chunk as Buffer);
	if (req.url === "/moved") return res.writeHead(302, { location: "/" }).end();
	if (req.url === "/big") return res.end("x".repeat(5000));
	if (req.url === "/trickle") return void res.write("a");
	res.end(`${req.method} ${Buffer.concat(body)}`);
});
/** The requests the API read, and the connections open to it. */
let read = 0;
const open = new Set<Socket>();
api.on("request", () => read++);
api.on("connection", (socket: Socket) => {
	open.add(socket);
	socket.on("close", () => open.delete(socket));
});
/** Says its whole answer before it is asked. */
const early = createTlsServer(destination, (socket) => {
	socket.on("error", () => {});
	socket.write("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nearly");
	socket.resume();
});
/** Takes a connection and never says a byte. */
const silent = createRawServer((socket) => socket.on("error", () => {}));
const proxy = createHttpServer();
proxy.on("connect", (req: IncomingMessage, client: Socket) => {
	const upstream = connect(Number(req.url?.split(":").at(-1)), "127.0.0.1", () => {
		client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
		upstream.pipe(client);
		client.pipe(upstream);
	});
	for (const side of [upstream, client]) side.on("error", () => {});
	client.on("close", () => upstream.destroy());
	upstream.on("close", () => client.destroy());
});
const ports = { api: 0, early: 0, silent: 0, proxy: 0 };
beforeAll(async () => {
	ports.api = await listening(api);
	ports.early = await listening(early);
	ports.silent = await listening(silent);
	ports.proxy = await listening(proxy);
});
afterAll(() => {
	for (const server of [api, early, silent, proxy]) server.close();
});

let started: TlsHelper[] = [];
let helpers: TlsProcesses;
beforeEach(() => {
	here.opened = 0;
	read = 0;
	started = [];
	helpers = tlsProcesses({
		size: 1,
		start: (opensslStore) => {
			const helper = startTlsHelper(opensslStore);
			started.push(helper);
			return helper;
		},
	});
});
afterEach(() => helpers.stop());

const anyPublic = policyOf(policySettings.parse({ "allow-any-public": true }));
const route = (): Route => ({
	proxy: new URL(`http://127.0.0.1:${ports.proxy}`),
	resolve: async () => ["127.0.0.1"],
	direct: () => false,
});
const ways = [
	["directly", () => undefined],
	["through the proxy's tunnel", route],
] as const;
const sending = (
	port: number,
	way: Route | undefined,
	{
		path = "/",
		request = {},
		timeoutMs = 5000,
		over = helpers,
		host = "idp.example.test",
		how = {},
	}: {
		path?: string;
		request?: OutboundRequest;
		timeoutMs?: number;
		over?: TlsProcesses;
		host?: string;
		how?: Omit<How, "helpers">;
	} = {},
) =>
	send(
		{
			url: new URL(`https://${host}:${port}${path}`),
			host,
			port,
			plain: false,
			loopback: true,
			internal: false,
		},
		request,
		{ maxBytes: 1000, timeoutMs },
		async () => ["127.0.0.1"],
		anyPublic,
		way,
		{ floor: testTlsOptions, ca: authority },
		undefined,
		{ helpers: over, ...how },
	);
const alive = ({ pid }: TlsHelper) => {
	try {
		return pid !== undefined && process.kill(pid, 0);
	} catch {
		return false;
	}
};
const allEnded = () => vi.waitFor(() => expect(started.some(alive)).toBe(false), 3000);

it.each(ways)(
	"makes its TLS in a process of its own %s, none in this one, ended once the answer is read",
	async (_, way) => {
		const answer = await sending(ports.api, way(), { request: { method: "POST", body: "hi" } });
		expect([answer.status, new TextDecoder().decode(answer.body)]).toEqual([200, "POST hi"]);
		expect([here.opened, started.length]).toEqual([0, 1]);
		// Its place is free once the answer is given.
		expect(started.some(alive)).toBe(false);
		expect((await sending(ports.api, way())).status).toBe(200);
	},
);

it.each(ways)(
	"ends the process at the request's deadline %s, in the handshake or in the body",
	async (_, way) => {
		for (const [port, path] of [
			[ports.silent, "/"],
			[ports.api, "/trickle"],
		] as const) {
			const failing = sending(port, way(), { path, timeoutMs: 700 });
			await expect(failing).rejects.toMatchObject({ failure: "timeout" });
			await allEnded();
		}
		expect([here.opened, started.length]).toEqual([0, 2]);
	},
);

it.each(ways)("ends the process where the answer is refused %s", async (_, way) => {
	await expect(sending(ports.api, way(), { path: "/moved" })).rejects.toMatchObject({
		reason: "redirect",
	});
	await allEnded();
	await expect(sending(ports.api, way(), { path: "/big" })).rejects.toMatchObject({
		failure: "too-large",
	});
	await allEnded();
});

it("checks the destination's certificate for the host the policy checked", async () => {
	await expect(sending(ports.api, undefined, { host: "other.example.test" })).rejects.toMatchObject(
		{ failure: "unreachable" },
	);
	expect(started).toHaveLength(1);
});

it.each(ways)(
	"is busy at once %s past the processes at once, and where none starts",
	async (_, way) => {
		const first = sending(ports.silent, way(), { timeoutMs: 1000 });
		first.catch(() => {});
		await vi.waitFor(() => expect(started).toHaveLength(1));
		await expect(sending(ports.api, way())).rejects.toMatchObject({ failure: "busy" });
		await expect(first).rejects.toMatchObject({ failure: "timeout" });
		const none = tlsProcesses({
			size: 1,
			start: () => {
				throw new Error("spawn EAGAIN");
			},
		});
		await expect(sending(ports.api, way(), { over: none })).rejects.toMatchObject({
			failure: "busy",
		});
		expect(here.opened).toBe(0);
	},
);

it("takes no process for a destination that takes no connection", async () => {
	await expect(sending(1, undefined)).rejects.toMatchObject({ failure: "unreachable" });
	expect(started).toHaveLength(0);
});

it("is where an outside party's destination goes, and no other, its chain asked for only where peers are checked", async () => {
	const given: [string, boolean][] = [];
	const asked: TlsProcesses = {
		over: (socket, peer) => {
			given.push([peer.host, peer.chain]);
			socket.destroy();
			return undefined;
		},
		starts: async () => false,
		stop: async () => {},
	};
	const outOf = (hosts: string[]) => {
		const settings = {
			"allow-any-public": true,
			proxy: `http://127.0.0.1:${ports.proxy}`,
			revocation: { hosts },
		};
		const tls = { floor: testTlsOptions, ca: authority };
		const lookup = async () => [];
		return outboundOver(
			section.parse(settings),
			lookup,
			tls,
			undefined,
			undefined,
			undefined,
			asked,
		);
	};
	const at = (name: string) => `https://${name}.example.test:${ports.api}/`;
	const out = outOf([]);
	for (const one of [out, outOf(["crl.example"])])
		await expect(one.fetch(at("chosen"), {}, { outsideChosen: true })).rejects.toMatchObject({
			failure: "busy",
		});
	expect((await out.fetch(at("idp"))).status).toBe(200);
	expect(given).toEqual([
		["chosen.example.test", false],
		["chosen.example.test", true],
	]);
	expect(await out.connectionsOf({ outsideChosen: true })).toBe(0);
});

const waiting = (ms: number) => new Promise((later) => setTimeout(later, ms));

it.each(ways)(
	"waits on the peer's check, given its chain, before any byte of the request goes %s",
	async (_, way) => {
		const seen: unknown[] = [];
		const check: PeerCheck = async (chain) => {
			seen.push(new X509Certificate(chain()?.leaf ?? "").subject);
			await waiting(50);
			seen.push(read);
		};
		expect((await sending(ports.api, way(), { how: { check } })).status).toBe(200);
		expect([seen, read, here.opened]).toEqual([["CN=idp.example.test", 0], 1, 0]);
	},
);

it.each(ways)(
	"fails with what ended the connection while its peer was checked %s, its place free once told",
	async (_, way) => {
		const ends: [string, () => unknown][] = [
			["busy", () => process.kill(started.at(-1)?.pid ?? 0, "SIGKILL")],
			["unreachable", () => [...open].map((socket) => socket.resetAndDestroy())],
		];
		for (const [failure, end] of ends) {
			const check = async () => {
				await waiting(20);
				end();
				await waiting(80);
			};
			await expect(sending(ports.api, way(), { how: { check } })).rejects.toMatchObject({
				failure,
			});
			expect(started.some(alive)).toBe(false);
			expect((await sending(ports.api, way())).status).toBe(200);
		}
		expect(read).toBe(2);
	},
);

it.each(ways)(
	"ends the process at the deadline while the peer is checked %s, nothing sent",
	async (_, way) => {
		const check: PeerCheck = (_chain, signal) =>
			new Promise((ended) => signal.addEventListener("abort", () => ended()));
		const failing = sending(ports.api, way(), { timeoutMs: 500, how: { check } });
		await expect(failing).rejects.toMatchObject({ failure: "timeout" });
		await allEnded();
		expect(read).toBe(0);
	},
);

it.each(ways)(
	"holds a checked connection %s to its deadline by the monotonic time, after the check and as it is first written",
	async (_, way) => {
		// Asked as the request begins, after the check, and at the first write.
		for (const passed of [1, 2]) {
			let asked = 0;
			const monotonic = () => (asked++ < passed ? 0 : 10_000);
			const failing = sending(ports.api, way(), { how: { check: async () => {}, monotonic } });
			await expect(failing).rejects.toMatchObject({ failure: "timeout" });
			expect(started.some(alive)).toBe(false);
		}
		expect(read).toBe(0);
	},
);

it.each(ways)(
	"answers from a peer that speaks before it is asked %s, its peer checked meanwhile",
	async (_, way) => {
		const answer = await sending(ports.early, way(), {
			how: { check: async () => void (await waiting(100)) },
		});
		expect(new TextDecoder().decode(answer.body)).toBe("early");
	},
);

it.each(ways)(
	"tells a process ended on its own from a connection lost %s while the answer is read",
	async (_, way) => {
		const ends: [string, () => unknown][] = [
			["busy", () => process.kill(started.at(-1)?.pid ?? 0, "SIGKILL")],
			["unreachable", () => [...open].map((socket) => socket.resetAndDestroy())],
		];
		for (const [failure, end] of ends) {
			read = 0;
			const failing = sending(ports.api, way(), { path: "/trickle" });
			failing.catch(() => {});
			await vi.waitFor(() => expect(read).toBe(1), 3000);
			// The answer's first byte reaches this side.
			await waiting(100);
			end();
			await expect(failing).rejects.toMatchObject({ failure });
		}
	},
);

it("ends the process of a request that cannot be made", async () => {
	const request = { headers: { "x-broken": "a\r\nb" } };
	await expect(sending(ports.api, undefined, { request })).rejects.toThrow();
	expect([started.length, started.some(alive)]).toEqual([1, false]);
});
