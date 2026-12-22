import type { Socket } from "node:net";
import { Duplex } from "node:stream";
import { getCACertificates } from "node:tls";
import type { tlsOf } from "../tls/tls.ts";
import { type StartTlsHelper, startTlsHelper, type TlsHelper } from "./process.ts";

/** The helper's process did not start, so the connection was never made. */
export class HelperNotStarted extends Error {
	constructor() {
		super("the TLS connection's helper process did not start");
	}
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
	 * plaintext; none, the socket destroyed, where no place is free. The process ends with the stream.
	 */
	over(socket: Socket, peer: Peer): Duplex | undefined;
	/** Whether a helper starts here, told by starting one and ending it. */
	starts(): Promise<boolean>;
	/** Ends every process, waiting until each is seen to end; none is started after. */
	stop(): Promise<void>;
}

/** How long a helper started to tell that one starts may take. */
const readyMs = 5000;

interface Said {
	readonly ready?: true;
	readonly data?: string;
	readonly end?: true;
	readonly closed?: true;
	readonly failed?: { readonly code?: string; readonly message?: string };
}

const lost = () => Object.assign(new Error("the connection was lost"), { code: "ECONNRESET" });

/** The stream of one helper's connection: what it writes goes to the helper, what the helper says is read, and its end ends the helper. */
class Carried extends Duplex {
	readonly #helper: TlsHelper;
	/** Whether both sides are done: what was read may still wait to be taken, and nothing more goes to the helper. */
	#over = false;
	constructor(helper: TlsHelper, socket: Socket, open: object) {
		super({ allowHalfOpen: true });
		this.#helper = helper;
		let ready = false;
		let ended = false;
		helper.on("message", (message) => {
			const said = message as Said;
			if (said.ready) ready = true;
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
			if (!this.destroyed && !this.#over) this.destroy(ready ? lost() : new HelperNotStarted());
		};
		helper.on("exit", gone);
		helper.on("error", gone);
		// A refused send is the helper gone, told by its exit. The connection is opened by a message of
		// its own: node sends it once the helper has the socket and this process's copy is closed, so
		// none of the peer's bytes is read here.
		helper.send({ take: true }, socket, () => {});
		helper.send({ open }, undefined, () => {});
	}
	override _read() {}
	override _write(chunk: Buffer, _encoding: BufferEncoding, done: (error?: Error | null) => void) {
		if (this.#over) return done();
		this.#helper.send({ data: chunk.toString("base64") }, undefined, done);
	}
	override _final(done: (error?: Error | null) => void) {
		if (this.#over) return done();
		this.#helper.send({ end: true }, undefined, done);
	}
	override _destroy(error: Error | null, done: (error?: Error | null) => void) {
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
	trusted = () => getCACertificates("default"),
}: {
	readonly size: number;
	readonly start?: StartTlsHelper;
	/** The authorities this process trusts; node's own answer unless a test gives one. */
	readonly trusted?: () => readonly string[];
}): TlsProcesses {
	/** Each running helper, by the promise of its end. */
	const running = new Map<TlsHelper, Promise<void>>();
	let taken = 0;
	let stopped = false;
	/** A helper started, holding a place until it is seen to end, or to have never started. */
	const started = (): TlsHelper | undefined => {
		let helper: TlsHelper;
		try {
			helper = start();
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
	return {
		over: (socket, { options, ...peer }) => {
			// Its errors are the helper's to tell once it is handed over.
			socket.on("error", () => {});
			if (stopped || taken >= size) {
				socket.destroy();
				return undefined;
			}
			const helper = started();
			if (helper === undefined) {
				socket.destroy();
				const failed = new Duplex({ read() {}, write: (_chunk, _encoding, done) => done() });
				process.nextTick(() => failed.destroy(new HelperNotStarted()));
				return failed;
			}
			return new Carried(helper, socket, { ca: trusted(), ...options, ...peer });
		},
		starts: async () => {
			const helper = stopped ? undefined : started();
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
		},
		stop: async () => {
			stopped = true;
			for (const helper of running.keys()) helper.kill();
			await Promise.all(running.values());
		},
	};
}
