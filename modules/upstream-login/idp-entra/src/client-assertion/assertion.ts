import {
	constants,
	createHash,
	createPrivateKey,
	type KeyObject,
	sign,
	X509Certificate,
} from "node:crypto";
import { promisify } from "node:util";
import type { Clock, Random } from "@mod/kernel";
import { UpstreamMismatch } from "@mod/upstreams";

/** The algorithms an assertion may be signed with. */
export const assertionAlgorithms = ["PS256"] as const;

export interface AssertionParts {
	readonly clientId: string;
	/** The token endpoint the assertion is for. */
	readonly audience: string;
	/** The certificate registered for the client, in PEM. */
	readonly certificate: string;
	/** The certificate's own key, in PKCS8 PEM. */
	readonly privateKey: string;
	readonly alg: (typeof assertionAlgorithms)[number];
	readonly lifetimeSeconds: number;
}

/** PS256's least modulus, in bits (RFC 7518 §3.5). */
const modulusFloor = 2048;

/** What `read` gives; undefined where it throws, so no library text goes on. */
function readable<T>(read: () => T): T | undefined {
	try {
		return read();
	} catch {
		return undefined;
	}
}

/** Whether a PEM text holds exactly one block, of this label. */
const oneBlock = (pem: string, label: string) =>
	pem.split("-----BEGIN ").length === 2 && pem.includes(`-----BEGIN ${label}-----`);

function certificateOf(pem: string): X509Certificate {
	const read = oneBlock(pem, "CERTIFICATE") ? readable(() => new X509Certificate(pem)) : undefined;
	if (!read) throw new UpstreamMismatch("is not one X.509 certificate in PEM", ["certificate"]);
	return read;
}

function keyOf(pem: string, certificate: X509Certificate): KeyObject {
	const refused = (reason: string) => new UpstreamMismatch(reason, ["private-key"]);
	const key = oneBlock(pem, "PRIVATE KEY") ? readable(() => createPrivateKey(pem)) : undefined;
	if (!key) throw refused("is not one private key in PKCS8 PEM");
	const bits = key.asymmetricKeyDetails?.modulusLength ?? 0;
	if (key.asymmetricKeyType !== "rsa" || bits < modulusFloor) {
		throw refused(`is not an RSA key of ${modulusFloor} bits or more`);
	}
	if (!certificate.checkPrivateKey(key)) throw refused("is not the certificate's key");
	return key;
}

const encoded = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
const signed = promisify(sign);

/**
 * The client's assertion (RFC 7523 §2.2), a new one at each call. Throws `UpstreamMismatch`, naming
 * no value, at the certificate or key it cannot sign with.
 */
export function assertionOf(
	parts: AssertionParts,
	runtime: { readonly clock: Clock; readonly random: Random },
): () => Promise<string> {
	const certificate = certificateOf(parts.certificate);
	const key = keyOf(parts.privateKey, certificate);
	const thumbprint = createHash("sha256").update(certificate.raw).digest("base64url");
	const header = encoded({ alg: parts.alg, typ: "JWT", "x5t#S256": thumbprint });
	return async () => {
		const now = Math.floor(runtime.clock.now() / 1000);
		const claims = encoded({
			iss: parts.clientId,
			sub: parts.clientId,
			aud: parts.audience,
			jti: Buffer.from(runtime.random.bytes(16)).toString("base64url"),
			iat: now,
			nbf: now,
			exp: now + parts.lifetimeSeconds,
		});
		const input = `${header}.${claims}`;
		// The salt is as long as the digest (RFC 7518 §3.5).
		const pss = { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 };
		const signature = await signed("sha256", Buffer.from(input), pss);
		return `${input}.${signature.toString("base64url")}`;
	};
}
