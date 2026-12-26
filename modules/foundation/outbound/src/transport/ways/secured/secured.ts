import type { Duplex } from "node:stream";
import { OutboundUnavailable } from "../../../contract.ts";
import type { PeerChain } from "../../../tls/tls.ts";

/** A check of a TLS peer, waited on before any byte of a request goes: given what reads the peer's chain, throwing where it cannot. */
export type PeerCheck = (chain: () => PeerChain | undefined, signal: AbortSignal) => Promise<void>;

/** A request's deadline on the kernel's monotonic time: the time, and when the deadline falls. */
export interface Until {
	readonly monotonic: () => number;
	readonly at: number;
}

/** What a request holds its connection to between the handshake and its first byte. */
export interface Held {
	readonly check?: PeerCheck;
	readonly until?: Until;
}

/**
 * Waits until a TLS connection's handshake is done, told by its `secureConnect`, and its peer
 * checked, the deadline asked again after; else ends it and throws what ended it.
 */
export async function secured(
	connection: Duplex,
	chain: () => PeerChain | undefined,
	signal: AbortSignal,
	{ check, until }: Held,
): Promise<void> {
	let lost: unknown;
	// Kept for the connection's life: an error while the peer is checked must not go unheard.
	connection.on("error", (error) => {
		lost ??= error;
	});
	const gone = () => lost ?? new OutboundUnavailable("unreachable");
	let aborted = () => {};
	let closed = () => {};
	try {
		await new Promise<void>((done, failed) => {
			aborted = () => failed(new OutboundUnavailable("timeout"));
			closed = () => failed(gone());
			signal.addEventListener("abort", aborted, { once: true });
			connection.once("close", closed);
			connection.once("secureConnect", () => done());
			if (signal.aborted) aborted();
		}).finally(() => {
			signal.removeEventListener("abort", aborted);
			connection.off("close", closed);
		});
		await check?.(chain, signal);
		// Timers held back by the check get their turn; the deadline is then asked by the monotonic
		// time, which a timer held back cannot pass.
		await new Promise((later) => setTimeout(later, 0));
		if (lost !== undefined || connection.destroyed) throw gone();
		if (signal.aborted || (until && until.monotonic() >= until.at))
			throw new OutboundUnavailable("timeout");
	} catch (error) {
		connection.destroy();
		throw error;
	}
	if (until === undefined) return;
	// The deadline is asked again as the request is first written: writing out its headers takes time too.
	const write = connection.write;
	connection.write = ((...args: Parameters<typeof write>) => {
		connection.write = write;
		if (until.monotonic() < until.at) return write.apply(connection, args);
		connection.destroy(new OutboundUnavailable("timeout"));
		return false;
	}) as typeof write;
}
