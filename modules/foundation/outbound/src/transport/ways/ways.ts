import { Agent as PlainAgent, request as plainRequest } from "node:http";
import { Agent as TlsAgent } from "node:https";
import type { LookupFunction, Socket } from "node:net";
import { isIP, connect as plainConnect } from "node:net";
import { Duplex } from "node:stream";
import { type TLSSocket, connect as tlsConnect } from "node:tls";
import type { Admitted, Policy } from "@mod/outbound-policy";
import {
	isOutboundUnavailable,
	type OutboundFailure,
	OutboundUnavailable,
} from "../../contract.ts";
import { noteHandshake, peerChainOf, type Tls, tlsOf } from "../../tls/tls.ts";
import { HelperGone, type TlsProcesses } from "../../tls-process/contract.ts";
import type { Resolver, Route } from "../transport.ts";
import { type Held, secured } from "./secured/secured.ts";

export type { PeerCheck } from "./secured/secured.ts";

export const unbracketed = (host: string) => host.replace(/^\[(.*)\]$/, "$1");

export const unavailable = (failure: OutboundFailure) => new OutboundUnavailable(failure);

/** A failure of the connection, past the deadline or not; Node's error for headers past its cap. */
export const failedAs = (error: unknown, signal: AbortSignal) => {
	if (isOutboundUnavailable(error)) return error;
	if (signal.aborted) return unavailable("timeout");
	// The helper's end tells nothing of the destination.
	if (error instanceof HelperGone) return unavailable("busy");
	const code = (error as { code?: unknown } | undefined)?.code;
	return noteHandshake(
		unavailable(code === "HPE_HEADER_OVERFLOW" ? "too-large" : "unreachable"),
		error,
	);
};

/** The address the URL names, as written, never as the IPv4 address it may carry; none for a name. */
export const writtenAddress = (admitted: Admitted) =>
	admitted.address ?? (isIP(admitted.host) !== 0 ? admitted.host : undefined);

async function addressesOf(admitted: Admitted, resolve: Resolver, signal: AbortSignal) {
	const written = writtenAddress(admitted);
	if (written !== undefined) return [written];
	// A deadline already past fires no more; the listener lives as long as this request's signal.
	if (signal.aborted) throw unavailable("timeout");
	const deadline = new Promise<never>((_, reject) =>
		signal.addEventListener("abort", () => reject(unavailable("timeout"))),
	);
	// Started inside the chain, so a resolver that throws at once is caught as well. The name is
	// resolved as the URL writes it, a trailing dot kept; the lists compare `host`.
	const resolved = Promise.resolve().then(() =>
		resolve(unbracketed(admitted.url.hostname), signal),
	);
	return Promise.race([resolved, deadline]).catch((error: unknown) => {
		throw failedAs(error, signal);
	});
}

/**
 * How the proxy is reached: its name resolved as the deployment's own, never by this process's own
 * lookup; every address it answers is offered, so each family is tried in turn within the deadline.
 */
async function proxyReach(route: Route, signal: AbortSignal) {
	const proxyHost = unbracketed(route.proxy.hostname);
	let addresses: readonly string[] = [proxyHost];
	if (isIP(proxyHost) === 0) {
		try {
			addresses = await route.resolve(proxyHost, signal);
		} catch (error) {
			throw failedAs(error, signal);
		}
	}
	const lookup: LookupFunction = (_name, options, answered) => {
		const found = addresses
			.filter((address) => !options.family || isIP(address) === options.family)
			.map((address) => ({ address, family: isIP(address) }));
		const [first] = found;
		if (first === undefined) {
			answered(Object.assign(new Error("no address"), { code: "ENOTFOUND" }), "", 0);
		} else if (options.all) answered(null, found);
		else answered(null, first.address, first.family);
	};
	return { proxyHost, lookup };
}

/** A tunnel to the destination through the proxy, by CONNECT; the proxy resolves the name and checks its addresses. */
async function tunnel(route: Route, admitted: Admitted, signal: AbortSignal) {
	// The name as the URL writes it, a trailing dot kept, as `addressesOf` resolves one: without its
	// dot, the proxy's resolver would apply its search domains.
	const named = writtenAddress(admitted) ?? unbracketed(admitted.url.hostname);
	const target = `${isIP(named) === 6 ? `[${named}]` : named}:${admitted.port}`;
	const { proxyHost, lookup } = await proxyReach(route, signal);
	return new Promise<Socket>((opened, failed) => {
		const asking = plainRequest({
			host: proxyHost,
			lookup,
			port: route.proxy.port || 80,
			method: "CONNECT",
			path: target,
			headers: {
				host: target,
				...(route.authorization ? { "proxy-authorization": route.authorization } : {}),
			},
			agent: false,
			signal,
		});
		asking.on("connect", (answer, socket) => {
			if (answer.statusCode === 200) return opened(socket);
			socket.destroy();
			failed(unavailable("proxy-refused"));
		});
		asking.on("error", (error) => failed(failedAs(error, signal)));
		asking.end();
	});
}

/** A connection made in this process, once it may carry its request. */
async function here(
	connection: TLSSocket,
	signal: AbortSignal,
	how: Held,
): Promise<Pick<Way, "carry" | "release">> {
	try {
		await secured(connection, () => peerChainOf(connection), signal, how);
	} catch (error) {
		throw failedAs(error, signal);
	}
	const agent = new TlsAgent({ keepAlive: false });
	agent.createConnection = () => handed(connection);
	return { carry: { agent }, release: () => connection.destroy() };
}

/** Waits for an end, never past the deadline. */
const endedBy = (ended: Promise<void>, signal: AbortSignal) =>
	new Promise<void>((done) => {
		if (signal.aborted) return done();
		signal.addEventListener("abort", () => done(), { once: true });
		ended.then(done);
	});

/** A connection made in a process of its own over a connected socket, once it may carry its request; `busy` where no place is free. A failure is thrown once the process has ended. */
async function apart(
	socket: Socket,
	helpers: TlsProcesses,
	peer: ReturnType<typeof tlsPeer>,
	tls: Tls,
	signal: AbortSignal,
	how: Held,
): Promise<Way> {
	const made = helpers.over(socket, {
		...peer,
		options: tlsOf(tls),
		chain: how.check !== undefined,
	});
	if (made === undefined) throw unavailable("busy");
	const { stream } = made;
	const gone = () => {
		stream.destroy();
		return endedBy(made.ended, signal);
	};
	try {
		await secured(stream, made.chain, signal, how);
	} catch (error) {
		const failure = failedAs(error, signal);
		await gone();
		throw failure;
	}
	const agent = new TlsAgent({ keepAlive: false });
	agent.createConnection = () => stream;
	return { carry: { agent }, release: () => stream.destroy(), gone };
}

/** A connected socket to an address, none of its bytes read here. */
const connected = (at: { host: string; port: number }, signal: AbortSignal) =>
	new Promise<Socket>((opened, failed) => {
		if (signal.aborted) return failed(unavailable("timeout"));
		const socket = plainConnect(at);
		socket.pause();
		const late = () => socket.destroy(unavailable("timeout"));
		signal.addEventListener("abort", late, { once: true });
		// Kept for the socket's life: an error once connected is told as TLS is made over it.
		socket.on("error", (error) => {
			signal.removeEventListener("abort", late);
			failed(failedAs(error, signal));
		});
		socket.once("connect", () => {
			signal.removeEventListener("abort", late);
			opened(socket);
		});
	});

/** Who a certificate is checked for: an address, `host` as given, taking no server name; or a name. */
const tlsPeer = (admitted: Admitted, literal: boolean, host = admitted.host) => ({
	host,
	...(literal ? {} : { servername: admitted.host }),
});

/** What TLS to the destination is held to, and the processes it is made in; in this one where none are given. */
type Asked = Held & { readonly helpers?: TlsProcesses };

/** What `Duplex.from` joins: node takes a pair of its own streams too, though its types name web streams alone. */
type Pair = Parameters<typeof Duplex.from>[0];

/** A checked connection on a stream of its own, as node refuses a request an open one with bytes unread, TLS's own records too; its errors heard to its end, it is let go once written, as node's socket is. */
function handed(socket: TLSSocket): Duplex {
	const stream = Duplex.from({ readable: socket, writable: socket } as unknown as Pair);
	stream.on("error", () => {});
	const destroySoon = () => {
		if (stream.writable) stream.end();
		if (stream.writableFinished) stream.destroy();
		else stream.once("finish", () => stream.destroy());
	};
	return Object.assign(stream, { destroySoon });
}

/** How a request reaches its destination, and what to let go if it is never made. */
export interface Way {
	readonly carry: { readonly agent: PlainAgent };
	/** Where the request itself goes, the proxy's for one it carries in absolute form; else the destination. */
	readonly to?: {
		readonly host: string;
		readonly port: number;
		readonly lookup: LookupFunction;
		readonly path: string;
		readonly headers: Readonly<Record<string, string>>;
	};
	readonly release: () => void;
	/** Lets go of what the way holds apart, waiting on its end, never past the deadline; none where it holds nothing. */
	readonly gone?: () => Promise<void>;
}

/**
 * Plain http through the proxy, as an absolute-form request to it (signed material alone, which the
 * caller asks for): the proxy resolves the name and checks its addresses; only an address in the URL
 * is checked here. The proxy's credentials go to the proxy alone.
 */
async function plainViaProxy(
	route: Route,
	admitted: Admitted,
	policy: Pick<Policy, "admitAddresses">,
	signal: AbortSignal,
): Promise<Way> {
	const written = writtenAddress(admitted);
	if (written !== undefined) policy.admitAddresses([written], admitted);
	const { proxyHost, lookup } = await proxyReach(route, signal);
	return {
		carry: { agent: new PlainAgent({ keepAlive: false }) },
		to: {
			host: proxyHost,
			port: Number(route.proxy.port || 80),
			lookup,
			path: `${admitted.url.origin}${admitted.url.pathname}${admitted.url.search}`,
			headers: route.authorization ? { "proxy-authorization": route.authorization } : {},
		},
		release: () => {},
	};
}

/** Through the proxy's tunnel, on a one-off agent whose TLS checks the destination's certificate; only an address in the URL is checked here, a name's are the proxy's. */
async function viaProxy(
	route: Route,
	admitted: Admitted,
	policy: Pick<Policy, "admitAddresses">,
	signal: AbortSignal,
	tls: Tls,
	how: Asked,
): Promise<Way> {
	const written = writtenAddress(admitted);
	const literal = written !== undefined;
	if (written !== undefined) policy.admitAddresses([written], admitted);
	const socket = await tunnel(route, admitted, signal);
	const peer = tlsPeer(admitted, literal);
	if (how.helpers) return apart(socket, how.helpers, peer, tls, signal, how);
	return here(tlsConnect({ socket, ...peer, ...tlsOf(tls) }), signal, how);
}

/** Directly, at the first of the checked addresses, on a one-off agent connecting there itself (a request's own lookup threw on a connect failing at once). */
async function atCheckedAddress(
	admitted: Admitted,
	resolve: Resolver,
	policy: Pick<Policy, "admitAddresses">,
	signal: AbortSignal,
	tls: Tls,
	how: Asked,
): Promise<Way> {
	const checked = policy.admitAddresses(await addressesOf(admitted, resolve, signal), admitted);
	const [address = ""] = checked;
	const at = { host: address, port: admitted.port };
	if (admitted.plain) {
		const agent = new PlainAgent({ keepAlive: false });
		agent.createConnection = () => plainConnect(at);
		return { carry: { agent }, release: () => {} };
	}
	const literal = isIP(admitted.host) !== 0;
	const peer = tlsPeer(admitted, literal, literal ? address : admitted.host);
	if (how.helpers) return apart(await connected(at, signal), how.helpers, peer, tls, signal, how);
	return here(tlsConnect({ ...peer, ...at, ...tlsOf(tls) }), signal, how);
}

/**
 * The way a request takes: directly, at an address checked here; through the proxy's tunnel over
 * TLS; or, for plain http the caller asks the proxy to carry, in absolute form to the proxy; but to
 * the route's direct hosts. Over TLS, the peer's check is waited on and the deadline held.
 */
export async function wayOf(
	admitted: Admitted,
	resolve: Resolver,
	policy: Pick<Policy, "admitAddresses">,
	route: Route | undefined,
	tls: Tls,
	signal: AbortSignal,
	how: Asked & { readonly plainThroughProxy: boolean },
): Promise<Way> {
	const proxied =
		route !== undefined &&
		(!admitted.plain || how.plainThroughProxy) &&
		!route.direct(admitted.host);
	if (!proxied) return atCheckedAddress(admitted, resolve, policy, signal, tls, how);
	if (admitted.plain) return plainViaProxy(route, admitted, policy, signal);
	return viaProxy(route, admitted, policy, signal, tls, how);
}
