import type { Socket } from "node:net";
import { Duplex } from "node:stream";
import { getCACertificates } from "node:tls";
import type { tlsOf } from "../tls/tls.ts";
import { type StartTlsHelper, startTlsHelper, type TlsHelper } from "./process.ts";

/** The helper's process did not start, or ended on its own: this process's trouble, telling nothing of the peer. */
export class HelperGone extends Error {
	constructor() {
		super("the TLS connection's helper process did not start, or ended");
	}
}

/** A connection made apart: the stream of its plaintext, and its process's end, seen. */
export interface Apart {
	readonly stream: Duplex;
	readonly ended: Promise<void>;
}

/** Who the connection is to, and the options it is held to, as data alone. */
export interface Peer {
	readonly host: string;
	/** None for an address, which sends no server name. */
	readonly servername?: string;
	/** The floor, and the authorities the peer's certificate is checked against; what this process trusts, unless given. */
	readonly options: ReturnType<typeof tlsOf>;
}

export interface TlsProcesses {
	/**
	 * A TLS connection over a connected socket, made in a process of its own, as a stream of its
	 * plaintext; none, the socket destroyed, where no place is free. The process ends with the stream,
	 * its place free once that end is seen.
	 */
	over(socket: Socket, peer: Peer): Apart | undefined;
	/** Whether a helper starts here, told by starting one and ending it, in a place of its own. */
	starts(): Promise<boolean>;
	/** Ends every process, waiting until each is seen to end; none is started after. */
	stop(): Promise<void>;
}

const readyMs = 5000;

interface Said {
	readonly ready?: true;
	readonly taken?: true;
	readonly data?: string;
	readonly end?: true;
	readonly closed?: true;
	readonly failed?: { readonly code?: string; readonly message?: string };
}

const lost = () => Object.assign(new Error("the connection was lost"), { code: "ECONNRESET" });

/** The most bytes one message carries to a helper, whose heap is small. */
const chunkBytes = 65_536;

/** The stream of one helper's connection: what it writes goes to the helper, what the helper says is read, and its end ends the helper. */
class Carried extends Duplex {
	readonly #helper: TlsHelper;
	readonly #socket: Socket;
	/** Whether both sides are done: what was read may still wait to be taken, and nothing more goes to the helper. */
	#over = false;
	/** Whether the helper was told to open the connection, and the write or end waiting until it is. */
	#opened = false;
	#held: (() => void) | undefined;
	constructor(helper: TlsHelper, socket: Socket, open: object) {
		super({ allowHalfOpen: true });
		this.#helper = helper;
		this.#socket = socket;
		let ended = false;
		helper.on("message", (message) => {
			const said = message as Said;
			if (said.taken) {
				// This copy is closed first: no byte of the peer's is read here, and its end is the helper's.
				socket.destroy();
				helper.send({ open }, undefined, () => {});
				this.#opened = true;
				this.#held?.();
			} else if (said.data !== undefined) this.push(Buffer.from(said.data, "base64"));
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
			if (!this.destroyed && !this.#over) this.destroy(new HelperGone());
		};
		helper.on("exit", gone);
		helper.on("error", gone);
		// A refused send is the helper gone, told by its exit.
		helper.send({ take: true }, socket, () => {});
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

/** What this process trusts: node's own default, OpenSSL's store by flag, or the authorities listed. */
export type Trust = "default" | "openssl-store" | readonly string[];

/** Whether a flag chose OpenSSL's store, on the command line or in `NODE_OPTIONS`. */
const storeFlag = () =>
	[...process.execArgv, ...(process.env.NODE_OPTIONS ?? "").split(/\s+/)].some((one) =>
		/^--use[-_]openssl[-_]ca$/.test(one),
	);

/** Node names none of OpenSSL's store, nor says that it was built to use it: the helper, this same node, then trusts by itself. */
export const trustedHere = (flagged = storeFlag()): Trust => {
	const now = new Set(getCACertificates("default"));
	const extra = getCACertificates("extra");
	const known = [...getCACertificates("bundled"), ...extra];
	if (flagged && [...now].every((one) => extra.includes(one))) return "openssl-store";
	const asStarted =
		known.every((one) => now.has(one)) && [...now].every((one) => known.includes(one));
	return asStarted ? "default" : [...now];
};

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
			helper.on("message", (message) => say((message as Said).ready === true));
			helper.on("exit", () => say(false));
			helper.on("error", () => say(false));
		});
		helper.kill();
		await running.get(helper);
		return ready;
	};
	let probing: Promise<boolean> | undefined;
	return {
		over: (socket, { options, ...peer }) => {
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
				return { stream: failed, ended: Promise.resolve() };
			}
			const listed = typeof trust === "string" ? {} : { ca: trust };
			return {
				stream: new Carried(helper, socket, { ...listed, ...options, ...peer }),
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
