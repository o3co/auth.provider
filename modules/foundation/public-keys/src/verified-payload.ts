import { type KeyObject, verify } from "node:crypto";
import { compactVerify, decodeProtectedHeader } from "jose";
import { isCanonicalJws } from "./jws.ts";
import { mlDsa } from "./ml-dsa.ts";
import { isVerifyAlgorithm } from "./public.ts";

/** Whether every extension a header calls critical is one that changes nothing: `b64`, and true. */
const understood = (header: Readonly<Record<string, unknown>>) =>
	header.crit === undefined ||
	(Array.isArray(header.crit) &&
		header.crit.length > 0 &&
		header.crit.every((name) => name === "b64") &&
		header.b64 === true);

/**
 * ML-DSA is verified by the platform's own `verify`, which Node calls stable; `jose` goes through
 * Web Crypto, whose ML-DSA it does not. So what `jose` checks beside the signature is checked here.
 */
function mlDsaPayload(jws: string, key: KeyObject, alg: string, keyType: string) {
	if (key.type !== "public" || key.asymmetricKeyType !== keyType) return undefined;
	if (!isCanonicalJws(jws)) return undefined;
	const header = decodeProtectedHeader(jws) as Readonly<Record<string, unknown>>;
	if (header.alg !== alg || !understood(header)) return undefined;
	const [, payload = "", signature = ""] = jws.split(".");
	const signed = Buffer.from(jws.slice(0, jws.lastIndexOf(".")));
	return verify(null, signed, key, Buffer.from(signature, "base64url"))
		? Buffer.from(payload, "base64url")
		: undefined;
}

/**
 * The payload of a compact JWS whose signature holds under a public key and the one algorithm given;
 * none for anything else: another `alg` in its header, a `crit` not understood, a key that is not
 * public or not of the algorithm's kind, or an algorithm not known here.
 */
export async function verifiedPayload(
	jws: string,
	key: KeyObject,
	alg: string,
): Promise<Uint8Array | undefined> {
	const set = mlDsa.get(alg);
	try {
		if (set) return mlDsaPayload(jws, key, alg, set.keyType);
		if (!isVerifyAlgorithm(alg)) return undefined;
		return (await compactVerify(jws, key, { algorithms: [alg] })).payload;
	} catch {
		return undefined;
	}
}
