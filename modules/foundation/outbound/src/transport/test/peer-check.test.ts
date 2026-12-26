import { X509Certificate } from "node:crypto";
import { createServer as createPlainServer, type Server } from "node:http";
import { createServer as createTlsServer } from "node:https";
import { type AddressInfo, connect, type Socket } from "node:net";
import type { TLSSocket } from "node:tls";
import { policyOf, policySettings } from "@mod/outbound-policy";
import { testTlsOptions } from "@mod/tls-options/testing";
import { afterAll, beforeAll, expect, it, vi } from "vitest";
// The package's contract first, as an app loads it: transport and credential import each other.
import "../../contract.ts";
import { authority, destination } from "../../../test/fixtures/certificates.ts";
import { type PeerCheck, type Route, send } from "../transport.ts";

// The TLS connections this process opens, as node's own makes them.
const app = vi.hoisted(() => ({ opened: [] as TLSSocket[] }));
vi.mock("node:tls", async (original) => {
	const real = await original<typeof import("node:tls")>();
	return {
		...real,
		connect: (...args: Parameters<typeof real.connect>) => {
			const socket = real.connect(...args);
			app.opened.push(socket);
			return socket;
		},
	};
});

const anyPublic = policyOf(policySettings.parse({ "allow-any-public": true }));
const tls = { floor: testTlsOptions, ca: authority };
/** Whether the check had ended when the destination read each request. */
const readAfterCheck: boolean[] = [];
let checked = false;
/** Bytes the destination received after a handshake, before any parse: a request begun, however cut. */
let received = 0;
let server: Server;
let proxy: Server;
let port = 0;
let proxyPort = 0;

beforeAll(async () => {
	server = createTlsServer(destination, (_req, res) => {
		readAfterCheck.push(checked);
		res.end("{}");
	});
	server.on("secureConnection", (socket) =>
		socket.on("data", (chunk: Buffer) => {
			received += chunk.length;
		}),
	);
	await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
	port = (server.address() as AddressInfo).port;
	proxy = createPlainServer();
	proxy.on("connect", (_req, client: Socket) => {
		const upstream = connect(port, "127.0.0.1", () => {
			client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
			upstream.pipe(client).pipe(upstream);
		});
		for (const end of [client, upstream]) end.on("error", () => {});
	});
	await new Promise<void>((done) => proxy.listen(0, "127.0.0.1", done));
	proxyPort = (proxy.address() as AddressInfo).port;
});
afterAll(() => {
	server.close();
	proxy.close();
});

const admitted = () => ({
	url: new URL(`https://idp.example.test:${port}/`),
	host: "idp.example.test",
	port,
	plain: false,
	// Loopback lets 127.0.0.1 pass the address check, so the handshake reaches the server.
	loopback: true,
	internal: false,
});
const route = (): Route => ({
	proxy: new URL(`http://127.0.0.1:${proxyPort}`),
	resolve: async () => ["127.0.0.1"],
	direct: () => false,
});
const sending = (
	way: Route | undefined,
	timeoutMs: number,
	check: PeerCheck,
	deadlineOf: (ms: number) => AbortSignal = AbortSignal.timeout,
	monotonic?: () => number,
) =>
	send(
		admitted(),
		{},
		{ maxBytes: 1000, timeoutMs },
		async () => ["127.0.0.1"],
		anyPublic,
		way,
		tls,
		deadlineOf,
		{ check, ...(monotonic ? { monotonic } : {}) },
	);

it("waits on the peer's check before any byte of the request goes, directly and through the proxy's tunnel", async () => {
	for (const way of [undefined, route()]) {
		checked = false;
		const peers: string[] = [];
		const answer = await sending(way, 2000, async (chain) => {
			peers.push(new X509Certificate(chain()?.leaf ?? "").subject);
			await new Promise((later) => setTimeout(later, 30));
			checked = true;
		});
		expect(answer.status).toBe(200);
		expect(peers).toEqual(["CN=idp.example.test"]);
	}
	expect(readAfterCheck).toEqual([true, true]);
});

it("ends the connection at the deadline while the peer is checked, sending nothing", async () => {
	const read = readAfterCheck.length;
	for (const way of [undefined, route()]) {
		const failing = sending(
			way,
			150,
			(_chain, signal) => new Promise((ended) => signal.addEventListener("abort", () => ended())),
		);
		await expect(failing).rejects.toMatchObject({ failure: "timeout" });
		expect(app.opened.at(-1)?.destroyed).toBe(true);
	}
	expect(readAfterCheck.length).toBe(read);
});

it("ends the connection at a deadline that came due while the check held its timer back, as work in hand does", async () => {
	const read = readAfterCheck.length;
	const before = received;
	// The deadline's timer cannot fire while the check holds the loop past it.
	const failing = sending(
		undefined,
		30,
		async () => {
			const until = Date.now() + 100;
			while (Date.now() < until) {}
		},
		AbortSignal.timeout,
		() => performance.now(),
	);
	await expect(failing).rejects.toMatchObject({ failure: "timeout" });
	expect(app.opened.at(-1)?.destroyed).toBe(true);
	expect(readAfterCheck.length).toBe(read);
	// Not a byte of the request went, though the timer fired only after the check.
	await new Promise((later) => setTimeout(later, 50));
	expect(received).toBe(before);
});

it("holds a checked connection to its deadline by the monotonic time, whatever its timer does, and by the timer alone without one", async () => {
	const before = received;
	// A deadline whose timer never fires, and a monotonic time the check moves past it.
	const never = () => new AbortController().signal;
	let time = 0;
	const passing = async () => {
		time += 1000;
	};
	await expect(sending(undefined, 500, passing, never, () => time)).rejects.toMatchObject({
		failure: "timeout",
	});
	await new Promise((later) => setTimeout(later, 50));
	expect(received).toBe(before);
	// Without a monotonic time, the timer alone holds it: here it never fires, so the request goes.
	expect((await sending(undefined, 500, passing, never)).status).toBe(200);
});

it("ends a checked connection whose deadline passes by the time its request is first written, sending nothing", async () => {
	const before = received;
	const never = () => new AbortController().signal;
	// In time when it is sent and when it is checked; past the deadline once the request is written.
	let reads = 0;
	const monotonic = () => (reads++ < 2 ? 0 : 10_000);
	await expect(sending(undefined, 500, async () => {}, never, monotonic)).rejects.toMatchObject({
		failure: "timeout",
	});
	await new Promise((later) => setTimeout(later, 50));
	expect(received).toBe(before);
});
