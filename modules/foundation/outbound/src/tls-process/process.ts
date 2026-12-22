/** The one place outbound starts a TLS connection's helper, in the launch form guard holds it to. */
import { fork } from "node:child_process";
import type { Socket } from "node:net";
import { join } from "node:path";

/** A started helper, as the module drives it. */
export interface TlsHelper {
	/** None where the process was never started. */
	readonly pid: number | undefined;
	/** Sends a message, a copy of a socket with it, this process's own left open; `sent` is told once it is, or why not. */
	send(message: object, socket: Socket | undefined, sent: (error: Error | null) => void): void;
	kill(): void;
	on(event: "message", listener: (message: unknown) => void): void;
	on(event: "exit", listener: () => void): void;
	on(event: "error", listener: (error: Error) => void): void;
}

/** Starts a helper; with `opensslStore`, one that trusts OpenSSL's own store, as this process does. */
export type StartTlsHelper = (opensslStore: boolean) => TlsHelper;

/** The helper of `helper.mjs`, on this node, with a small heap, none of the parent's environment but where OpenSSL reads its settings and, for its store, the authorities, and no standard input or output. */
export const startTlsHelper: StartTlsHelper = (opensslStore) => {
	const child = fork(join(import.meta.dirname, "helper.mjs"), [], {
		execPath: process.execPath,
		execArgv: ["--max-old-space-size=16", ...(opensslStore ? ["--use-openssl-ca"] : [])],
		env: {
			OPENSSL_CONF: process.env.OPENSSL_CONF,
			SSL_CERT_FILE: opensslStore ? process.env.SSL_CERT_FILE : undefined,
			SSL_CERT_DIR: opensslStore ? process.env.SSL_CERT_DIR : undefined,
			NODE_EXTRA_CA_CERTS: opensslStore ? process.env.NODE_EXTRA_CA_CERTS : undefined,
		},
		stdio: ["ignore", "ignore", "inherit", "ipc"],
		serialization: "json",
	});
	return {
		get pid() {
			return child.pid;
		},
		send: (message, socket, sent) => {
			if (!child.connected) return sent(new Error("the helper is gone"));
			child.send(message, socket, { keepOpen: true }, sent);
		},
		kill: () => {
			child.kill("SIGKILL");
		},
		on: (event: string, listener: (...args: never[]) => void) => {
			(child as NodeJS.EventEmitter).on(event, listener as (...args: unknown[]) => void);
		},
	} as TlsHelper;
};
