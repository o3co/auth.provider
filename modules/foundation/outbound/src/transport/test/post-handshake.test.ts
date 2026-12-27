import { createServer as createPlainServer, type Server } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { type AddressInfo, connect, createServer as createRawServer, type Socket } from "node:net";
import { createServer as createTlsServer, type TLSSocket } from "node:tls";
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
const closers: { close: () => unknown }[] = [];
const servers: Socket[] = [];
let api = 0;
let relayed = 0;
let open = 0;
let proxyPort = 0;

/**
 * The destination's bytes on their last hop to the app, held while `holding` is set and written on
 * at `release`: what the destination sends after the handshake, such as TLS 1.3 session tickets,
 * then waits unread on the app's connection.
 */
let holding = false;
const held: { readonly to: Socket; readonly chunk: Buffer }[] = [];
const forward = (from: Socket, to: Socket) => {
	from.on("data", (chunk: Buffer) => {
		if (holding) held.push({ to, chunk });
		else to.write(chunk);
	});
	from.on("end", () => to.end());
	for (const end of [from, to]) end.on("error", () => {});
};
/** Whether bytes wait unread on the app's connection, as node itself asks before a request takes it; none where node cannot ask. */
const unread = (socket: TLSSocket) =>
	(
		socket as unknown as { _handle?: { hasPendingRead?: () => boolean } }
	)._handle?.hasPendingRead?.();
const release = (socket: TLSSocket) => {
	holding = false;
	for (const { to, chunk } of held.splice(0)) to.write(chunk);
	const until = Date.now() + 500;
	while (unread(socket) === false && Date.now() < until) {}
	return unread(socket);
};

const listening = async (server: Server | ReturnType<typeof createRawServer>) => {
	await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
	closers.push(server);
	return (server.address() as AddressInfo).port;
};

beforeAll(async () => {
	// TLS 1.3 alone: its server sends its session tickets after the handshake.
	api = await listening(
		createHttpsServer({ ...destination, minVersion: "TLSv1.3" }, (req, res) => {
			if (req.url === "/switch")
				req.socket.write(
					"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n",
				);
			else res.end("{}");
		}),
	);
	// A destination that answers in full and keeps its side of the connection open.
	const keeping = createTlsServer({ ...destination, allowHalfOpen: true }, (socket) => {
		servers.push(socket);
		socket.on("error", () => {});
		socket.once("data", () => socket.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"));
	});
	open = await listening(keeping as unknown as Server);
	relayed = await listening(
		createRawServer((app) => {
			const upstream = connect(api, "127.0.0.1");
			app.pipe(upstream);
			forward(upstream, app);
		}),
	);
	const proxy = createPlainServer();
	proxy.on("connect", (req, client: Socket) => {
		const port = Number(new URL(`http://${req.url}`).port);
		const upstream = connect(port, "127.0.0.1", () => {
			client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
			client.pipe(upstream);
			forward(upstream, client);
		});
	});
	proxyPort = await listening(proxy);
});
afterAll(() => {
	for (const socket of servers) socket.destroy();
	for (const server of closers) server.close();
});

const admitted = (port: number, path = "/") => ({
	url: new URL(`https://idp.example.test:${port}${path}`),
	host: "idp.example.test",
	port,
	plain: false,
	loopback: true,
	internal: false,
});
const route = (): Route => ({
	proxy: new URL(`http://127.0.0.1:${proxyPort}`),
	resolve: async () => ["127.0.0.1"],
	direct: () => false,
});
const sending = (
	at: ReturnType<typeof admitted>,
	way: Route | undefined,
	check: PeerCheck,
	monotonic?: () => number,
) =>
	send(
		at,
		{},
		{ maxBytes: 1000, timeoutMs: 2000 },
		async () => ["127.0.0.1"],
		anyPublic,
		way,
		tls,
		AbortSignal.timeout,
		{ check, ...(monotonic ? { monotonic } : {}) },
	);
/** Whether the connection closed within a second. */
const closed = (socket: TLSSocket | undefined) =>
	new Promise<boolean>((done) => {
		if (!socket || socket.closed) return done(socket?.closed === true);
		socket.once("close", () => done(true));
		setTimeout(() => done(socket.closed), 1000);
	});

it("makes its request on a TLS connection whose peer's post-handshake records wait unread as the request is handed it, directly and through the proxy's tunnel", async (context) => {
	// Directly, the last hop is the relay's; through the tunnel, the proxy's.
	for (const [port, way] of [
		[relayed, undefined],
		[api, route()],
	] as const) {
		// The check holds the destination's bytes until some are held; the deadline, asked again
		// after the check, as the connection goes to the request, lets them go.
		const check: PeerCheck = async (_chain, signal) => {
			holding = true;
			while (held.length === 0 && !signal.aborted)
				await new Promise((later) => setTimeout(later, 1));
		};
		let asked = 0;
		let waited: boolean | undefined;
		const monotonic = () => {
			const socket = app.opened.at(-1);
			if (++asked === 2 && socket) waited = release(socket);
			return 0;
		};
		const answer = await sending(admitted(port), way, check, monotonic);
		// A node that cannot ask refuses no connection for its unread bytes.
		if (waited === undefined) return context.skip();
		expect([answer.status, waited]).toEqual([200, true]);
	}
});

it("answers a switch of protocols over TLS as unsupported, the connection let go and no error left unheard", async () => {
	for (const way of [undefined, route()]) {
		const failing = sending(admitted(api, "/switch"), way, async () => {});
		await expect(failing).rejects.toMatchObject({ failure: "unsupported-answer" });
		expect(await closed(app.opened.at(-1))).toBe(true);
	}
});

it("lets go of a TLS connection once its answer is read, though the destination keeps its side open", async () => {
	for (const way of [undefined, route()]) {
		const answer = await sending(admitted(open), way, async () => {});
		expect(answer.status).toBe(200);
		expect(await closed(app.opened.at(-1))).toBe(true);
	}
});
