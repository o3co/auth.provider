/** The one place outbound starts a TLS connection's helper, in the launch form guard holds it to. */
import { fork } from "node:child_process";
import type { Socket } from "node:net";
import { join } from "node:path";

/** A started helper, as the module drives it. */
export interface TlsHelper {
	/** None where the process was never started. */
	readonly pid: number | undefined;
	/** Sends a message, a socket handed over with it; `sent` is told once it is, or why not. */
	send(message: object, socket: Socket | undefined, sent: (error: Error | null) => void): void;
	kill(): void;
	on(event: "message", listener: (message: unknown) => void): void;
	on(event: "exit", listener: () => void): void;
	on(event: "error", listener: (error: Error) => void): void;
}

export type StartTlsHelper = () => TlsHelper;

/** The helper of `helper.mjs`, on this node, with a small heap, none of the parent's environment but where OpenSSL reads its settings, and no standard input or output. */
export const startTlsHelper: StartTlsHelper = () => {
	const child = fork(join(import.meta.dirname, "helper.mjs"), [], {
		execPath: process.execPath,
		execArgv: ["--max-old-space-size=16"],
		env: { OPENSSL_CONF: process.env.OPENSSL_CONF },
		stdio: ["ignore", "ignore", "inherit", "ipc"],
		serialization: "json",
	});
	return {
		get pid() {
			return child.pid;
		},
		send: (message, socket, sent) => {
			if (!child.connected) return sent(new Error("the helper is gone"));
			child.send(message, socket, {}, sent);
		},
		kill: () => {
			child.kill("SIGKILL");
		},
		on: (event: string, listener: (...args: never[]) => void) => {
			(child as NodeJS.EventEmitter).on(event, listener as (...args: unknown[]) => void);
		},
	} as TlsHelper;
};
