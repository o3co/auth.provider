import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";

/** A client's key (PKCS8 PEM) and the self-signed certificate it uploads for it. */
export interface Credential {
	readonly key: string;
	readonly cert: string;
}

const kinds = {
	rsa: ["-newkey", "rsa:2048"],
	/** Below the floor of 2048 bits. */
	short: ["-newkey", "rsa:1024"],
	/** A key its own algorithm identifier keeps to RSASSA-PSS. */
	pss: ["-newkey", "rsa-pss", "-pkeyopt", "rsa_keygen_bits:2048"],
	ec: ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"],
} as const;

/** A new credential made by openssl, its certificate good for two days, never kept on disk past the call. */
export async function credentialOf(kind: keyof typeof kinds): Promise<Credential> {
	const dir = await mkdtemp(join(tmpdir(), "idp-entra-"));
	try {
		const [key, cert] = [join(dir, "key.pem"), join(dir, "cert.pem")];
		await promisify(execFile)("openssl", [
			"req",
			"-x509",
			...kinds[kind],
			"-nodes",
			"-days",
			"2",
			"-subj",
			"/CN=client",
			"-keyout",
			key,
			"-out",
			cert,
		]);
		return { key: await readFile(key, "utf8"), cert: await readFile(cert, "utf8") };
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
}
