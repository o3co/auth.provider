import { join } from "node:path";
import type { TLSSocket } from "node:tls";
import { Worker } from "node:worker_threads";
import { policyOf, policySettings } from "@mod/outbound-policy";
import { testTlsOptions } from "@mod/tls-options/testing";
import { afterAll, beforeAll, expect, it, vi } from "vitest";
import "../../contract.ts";
import { authority } from "../../../test/fixtures/certificates.ts";
import { type Route, send } from "../transport.ts";

// Each TLS connection outbound makes is recorded. While `holding` is set, the thread is held as the
// connection is made, as a busy app's is, until the destination's first bytes wait unread on it:
// `waited` says whether they did, as node itself asks before a request takes a connection.
const made = vi.hoisted(() => ({
	holding: false,
	waited: undefined as boolean | undefined,
	sockets: [] as TLSSocket[],
}));
vi.mock("node:tls", async (original) => {
	const real = await original<typeof import("node:tls")>();
	const unread = (socket: TLSSocket) =>
		(
			socket as unknown as { _handle?: { hasPendingRead?: () => boolean } }
		)._handle?.hasPendingRead?.();
	return {
		...real,
		connect: (...args: Parameters<typeof real.connect>) => {
			const socket = real.connect(...args);
			made.sockets.push(socket);
			if (made.holding) {
				made.holding = false;
				const until = Date.now() + 2000;
				while (unread(socket) === false && Date.now() < until) {}
				made.waited = unread(socket);
			}
			return socket;
		},
	};
});

const anyPublic = policyOf(policySettings.parse({ "allow-any-public": true }));
const tls = { floor: testTlsOptions, ca: authority };
let peers: Worker;
let ports: { readonly api: number; readonly open: number; readonly proxy: number };

beforeAll(async () => {
	// On a thread of their own, the destinations answer while this one is held.
	peers = new Worker(join(import.meta.dirname, "fixtures", "peers.ts"));
	ports = await new Promise((started, failed) => {
		peers.once("message", started);
		peers.once("error", failed);
	});
});
afterAll(() => peers.terminate());

const admitted = (port: number, path = "/") => ({
	url: new URL(`https://idp.example.test:${port}${path}`),
	host: "idp.example.test",
	port,
	plain: false,
	loopback: true,
	internal: false,
});
const route = (): Route => ({
	proxy: new URL(`http://127.0.0.1:${ports.proxy}`),
	resolve: async () => ["127.0.0.1"],
	direct: () => false,
});
const sending = (at: ReturnType<typeof admitted>, way: Route | undefined) =>
	send(at, {}, { maxBytes: 1000, timeoutMs: 3000 }, async () => ["127.0.0.1"], anyPublic, way, tls);
/** Whether the connection closed within a second. */
const closed = (socket: TLSSocket | undefined) =>
	new Promise<boolean>((done) => {
		if (!socket || socket.closed) return done(socket?.closed === true);
		socket.once("close", () => done(true));
		setTimeout(() => done(socket.closed), 1000);
	});

it("makes its request through the proxy's tunnel on a TLS connection whose destination's records wait unread as the request is handed it", async (context) => {
	made.holding = true;
	made.waited = undefined;
	const answer = await sending(admitted(ports.api), route());
	// The connection was held; a node that cannot ask refuses none for its unread bytes.
	expect(made.holding).toBe(false);
	if (made.waited === undefined) return context.skip();
	expect([answer.status, made.waited]).toEqual([200, true]);
});

it("answers a switch of protocols over TLS as unsupported, the connection let go and no error left unheard", async () => {
	for (const way of [undefined, route()]) {
		const failing = sending(admitted(ports.api, "/switch"), way);
		await expect(failing).rejects.toMatchObject({ failure: "unsupported-answer" });
		expect(await closed(made.sockets.at(-1))).toBe(true);
	}
});

it("lets go of a TLS connection once its answer is read, though the destination keeps its side open", async () => {
	for (const way of [undefined, route()]) {
		const answer = await sending(admitted(ports.open), way);
		expect(answer.status).toBe(200);
		expect(await closed(made.sockets.at(-1))).toBe(true);
	}
});
