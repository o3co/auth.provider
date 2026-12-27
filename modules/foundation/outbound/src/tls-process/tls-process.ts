import type { Socket } from "node:net";
import { Duplex } from "node:stream";
import { chainOf, type PeerChain, type tlsOf } from "../tls/tls.ts";
import { type StartTlsHelper, startTlsHelper, type TlsHelper } from "./process.ts";
import { type Trust, trustedHere } from "./trust/trust.ts";

/** The helper's process did not start, or ended on its own: this process's trouble, telling nothing of the peer. */
export class HelperGone extends Error {
	constructor() {
		super("the TLS connection's helper process did not start, or ended");
	}
}

/** A connection made apart: the stream of its plaintext, saying `secureConnect` as node's own does, and its process's end, seen. */
export interface Apart {
	readonly stream: Duplex;
	/** The peer's chain, once `secureConnect` is said; it throws where it could not be read, or was not asked for. */
	readonly chain: () => PeerChain | undefined;
	readonly ended: Promise<void>;
}

/** Who the connection is to, and the options it is held to, as data alone. */
export interface Peer {
	readonly host: string;
	/** None for an address, which sends no server name. */
	readonly servername?: string;
	/** The floor, and the authorities the peer's certificate is checked against; what this process trusts, unless given. */
	readonly options: ReturnType<typeof tlsOf>;
	/** Whether the peer's chain is wanted. */
	readonly chain: boolean;
}

export interface TlsProcesses {
	/** A TLS connection over a connected socket, its process ended with the stream; none, the socket destroyed, where no place is free. The stream's errors are the caller's to hear from the call on. */
	over(socket: Socket, peer: Peer): Apart | undefined;
	/** Whether a helper starts here, told by starting one and ending it, in the place a connection would take. */
	starts(): Promise<boolean>;
	/** Ends every process, waiting until each is seen to end; none is started after. */
	stop(): Promise<void>;
}

const readyMs = 5000;

interface Said {
	readonly ready?: true;
	readonly taken?: true;
	readonly secure?: unknown;
	readonly data?: string;
	readonly end?: true;
	readonly closed?: true;
	readonly failed?: { readonly code?: string; readonly message?: string };
}

/** Whether a message is one a helper says; `secure` is read apart. */
const isSaid = (message: unknown): message is Said =>
	typeof message === "object" &&
	message !== null &&
	["string", "undefined"].includes(typeof (message as Said).data);

const lost = () => Object.assign(new Error("the connection was lost"), { code: "ECONNRESET" });

/** The most bytes one message carries to a helper, whose heap is small. */
const chunkBytes = 65_536;

/** The most bytes of certificates a peer's chain may take here: past what TLS takes of a peer, and an issuer from the store. */
const chainBytes = 131_072;

/** What a helper read of the peer's chain, if it could; it throws where that is not what this process asked for. */
function chainSaid(secure: unknown, wanted: boolean): readonly Uint8Array[] | undefined {
	if (typeof secure !== "object" || secure === null) throw new HelperGone();
	const { chain } = secure as { readonly chain?: unknown };
	if (chain === undefined) return undefined;
	if (!wanted || !Array.isArray(chain) || !chain.every((one) => typeof one === "string"))
		throw new HelperGone();
	const read = chain.map((one: string) => new Uint8Array(Buffer.from(one, "base64")));
	if (read.reduce((sum, one) => sum + one.length, 0) > chainBytes) throw new HelperGone();
	return read;
}

/** The stream of one helper's connection: what it writes goes to the helper, what the helper says is read, and its end ends the helper. */
class Carried extends Duplex {
	readonly #helper: TlsHelper;
	readonly #socket: Socket;
	/** Whether both sides are done: what was read may still wait to be taken, and nothing more goes to the helper. */
	#over = false;
	/** Whether the helper was told to open the connection, and the write or end waiting until it is. */
	#opened = false;
	#held: (() => void) | undefined;
	#secure = false;
	#chain: readonly Uint8Array[] | undefined;
	constructor(helper: TlsHelper, socket: Socket, open: object, wanted: boolean) {
		super({ allowHalfOpen: true });
		this.#helper = helper;
		this.#socket = socket;
		let ended = false;
		helper.on("message", (message) => {
			if (!isSaid(message) || (message.taken && this.#opened)) return this.#gone();
			const said = message;
			if (said.taken) {
				// This copy is closed first: no byte of the peer's is read here, and its end is the helper's.
				socket.destroy();
				helper.send(wanted ? { open, chain: chainBytes } : { open }, undefined, () => {});
				this.#opened = true;
				this.#held?.();
			} else if (said.secure !== undefined) this.#secured(said.secure, wanted);
			else if (said.data !== undefined) this.push(Buffer.from(said.data, "base64"));
			else if (said.end) {
				ended = true;
				this.push(null);
			} else if (said.failed) {
				const { code, message: text } = said.failed;
				this.destroy(Object.assign(new Error(text), code === undefined ? {} : { code }));
			} else if (said.closed && !ended) this.destroy(lost());
			else if (said.closed) {
				this.#over = true;
				helper.kill();
				this.end();
			}
		});
		const gone = () => {
			socket.destroy();
			if (!this.#over) this.#gone();
		};
		helper.on("exit", gone);
		helper.on("error", gone);
		// A refused send is the helper gone, told by its exit.
		helper.send({ take: true }, socket, () => {});
	}
	#gone() {
		if (!this.destroyed) this.destroy(new HelperGone());
	}
	#secured(secure: unknown, wanted: boolean) {
		if (this.destroyed) return;
		try {
			if (this.#secure) throw new HelperGone();
			this.#chain = chainSaid(secure, wanted);
		} catch (gone) {
			this.destroy(gone as HelperGone);
			return;
		}
		this.#secure = true;
		this.emit("secureConnect");
	}
	chain(): PeerChain | undefined {
		if (this.#chain === undefined) throw new Error("the peer's chain was not read");
		return chainOf(this.#chain);
	}
	override _read() {}
	override _write(chunk: Buffer, encoding: BufferEncoding, done: (error?: Error | null) => void) {
		if (this.#over) return done();
		if (!this.#opened) {
			this.#held = () => this._write(chunk, encoding, done);
			return;
		}
		const rest = chunk.subarray(chunkBytes);
		const data = chunk.subarray(0, chunkBytes).toString("base64");
		this.#helper.send({ data }, undefined, (error) => {
			if (error) return;
			if (rest.length > 0) this._write(rest, encoding, done);
			else done();
		});
	}
	override _final(done: (error?: Error | null) => void) {
		if (this.#over) return done();
		if (!this.#opened) {
			this.#held = () => this._final(done);
			return;
		}
		this.#helper.send({ end: true }, undefined, (error) => {
			if (!error) done();
		});
	}
	override _destroy(error: Error | null, done: (error?: Error | null) => void) {
		this.#socket.destroy();
		this.#helper.kill();
		done(error);
	}
	/** As node's socket is let go once its answer is read. */
	destroySoon() {
		this.destroy();
	}
}

/** TLS connections each in a process of its own, `size` at once. */
export function tlsProcesses({
	size,
	start = startTlsHelper,
	trusted = () => trustedHere(),
}: {
	readonly size: number;
	readonly start?: StartTlsHelper;
	/** What this process trusts, unless a test gives another. */
	readonly trusted?: () => Trust;
}): TlsProcesses {
	/** Each running helper, by the promise of its end. */
	const running = new Map<TlsHelper, Promise<void>>();
	let taken = 0;
	let stopped = false;
	/** A helper started, holding a place until it is seen to end, or to have never started. */
	const started = (fromStore: boolean): TlsHelper | undefined => {
		let helper: TlsHelper;
		try {
			helper = start(fromStore);
		} catch {
			return undefined;
		}
		taken++;
		const end = new Promise<void>((seen) => {
			helper.on("exit", seen);
			helper.on("error", () => {
				if (helper.pid === undefined) seen();
			});
		}).then(() => {
			taken--;
			running.delete(helper);
		});
		running.set(helper, end);
		return helper;
	};
	const probe = async () => {
		while (!stopped && taken >= size) await Promise.race(running.values());
		const helper = stopped ? undefined : started(trusted() === "openssl-store");
		if (helper === undefined) return false;
		const ready = await new Promise<boolean>((told) => {
			const late = setTimeout(() => told(false), readyMs);
			const say = (answer: boolean) => {
				clearTimeout(late);
				told(answer);
			};
			helper.on("message", (message) => say(isSaid(message) && message.ready === true));
			helper.on("exit", () => say(false));
			helper.on("error", () => say(false));
		});
		helper.kill();
		await running.get(helper);
		return ready;
	};
	let probing: Promise<boolean> | undefined;
	return {
		over: (socket, { options, chain, ...peer }) => {
			// Its errors are the helper's to tell once it is handed over.
			socket.on("error", () => {});
			if (stopped || taken >= size) {
				socket.destroy();
				return undefined;
			}
			const trust = trusted();
			const helper = started(trust === "openssl-store");
			if (helper === undefined) {
				socket.destroy();
				const failed = new Duplex({ read() {}, write: (_chunk, _encoding, done) => done() });
				process.nextTick(() => failed.destroy(new HelperGone()));
				const none = () => undefined;
				return { stream: failed, chain: none, ended: Promise.resolve() };
			}
			const listed = typeof trust === "string" ? {} : { ca: trust };
			const stream = new Carried(helper, socket, { ...listed, ...options, ...peer }, chain);
			return {
				stream,
				chain: () => stream.chain(),
				ended: running.get(helper) ?? Promise.resolve(),
			};
		},
		starts: () => {
			probing ??= probe().finally(() => {
				probing = undefined;
			});
			return probing;
		},
		stop: async () => {
			stopped = true;
			for (const helper of running.keys()) helper.kill();
			await Promise.all(running.values());
		},
	};
}
