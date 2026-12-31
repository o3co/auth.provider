import { sign as signBytes } from "node:crypto";
import { promisify } from "node:util";
import type { Log } from "@mod/kernel";
import { isCanonicalJws, verifiedPayload } from "@mod/public-keys";
import {
	CompactSign,
	compactVerify,
	decodeProtectedHeader,
	type ProtectedHeaderParameters,
} from "jose";
import type { AccessTokenSigning, Keys, VerifyResult } from "../contract.ts";
import { allRings, expired, type Ring, type RingKey, type Rings } from "./ring.ts";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function headerOf(token: string): ProtectedHeaderParameters | undefined {
	try {
		return decodeProtectedHeader(token);
	} catch {
		return undefined;
	}
}

const signedByPlatform = promisify(signBytes);

/**
 * The compact JWS of the payload. ML-DSA is signed by the platform's own `sign`, which Node calls
 * stable; `jose` goes through Web Crypto, whose ML-DSA it does not.
 */
async function compactJws(payload: Uint8Array, typ: string, { alg, kid, key }: RingKey) {
	const header = { alg, typ, kid };
	if (!key.asymmetricKeyType?.startsWith("ml-dsa-")) {
		return new CompactSign(payload).setProtectedHeader(header).sign(key);
	}
	const parts = [encoder.encode(JSON.stringify(header)), payload];
	const signed = parts.map((part) => Buffer.from(part).toString("base64url")).join(".");
	const signature = await signedByPlatform(null, Buffer.from(signed), key);
	return `${signed}.${signature.toString("base64url")}`;
}

/** The payload the key's signature holds for. HS256's secret is no public key, so it is verified here. */
async function signedPayload(token: string, key: RingKey): Promise<Uint8Array | undefined> {
	if (key.alg !== "HS256") return verifiedPayload(token, key.key, key.alg);
	try {
		return (await compactVerify(token, key.key, { algorithms: ["HS256"] })).payload;
	} catch {
		return undefined;
	}
}

function claimsOf(payload: Uint8Array): unknown {
	try {
		return JSON.parse(decoder.decode(payload));
	} catch {
		return undefined;
	}
}

/** Signing and verifying under a `typ`, with the rings' keys. */
type RingSigner = Pick<Keys, "sign" | "verify" | "algorithms">;

/** The key paths of the claims whose value is null, in objects at any depth, arrays' among them. */
function nullClaims(value: unknown, at = "", found: string[] = []): string[] {
	if (Array.isArray(value)) {
		for (const [i, item] of value.entries()) nullClaims(item, `${at}[${i}]`, found);
	} else if (typeof value === "object" && value !== null) {
		for (const [key, claim] of Object.entries(value)) {
			const path = at ? `${at}.${key}` : key;
			if (claim === null) found.push(path);
			else nullClaims(claim, path, found);
		}
	}
	return found;
}

/** An HS256 secret verifies its own tokens; an asymmetric signing key verifies through its public half. */
const verifiersOf = ({ signing, publicKeys }: Ring): readonly RingKey[] =>
	signing.alg === "HS256" ? [signing, ...publicKeys] : publicKeys;

function ringSigner(rings: Rings, now: () => number, log: Log): RingSigner {
	const byDefault = new Set(verifiersOf(rings.defaultRing));
	const byKid = new Map(
		allRings(rings)
			.flatMap(verifiersOf)
			.map((k) => [k.kid, k]),
	);
	const signingBy = new Map(allRings(rings).map(({ signing }) => [signing.alg, signing]));
	return {
		algorithms: () => [...signingBy.keys()],
		sign: async (claims, typ, { algorithm } = {}) => {
			const key = algorithm === undefined ? rings.defaultRing.signing : signingBy.get(algorithm);
			if (!key) throw new TypeError("keys: no current key signs with the algorithm named");
			// No claim is written as null (OpenID Connect Core §13.3): one with no value is left out.
			// Read back from what is signed: NaN, Infinity, undefined in a list and a toJSON's null are null there too.
			const nulls = nullClaims(JSON.parse(JSON.stringify(claims)));
			if (nulls.length > 0) {
				// The caller's failure is logged by its kind alone; this names the claims, never their values.
				log.error("keys.null_claims", { claims: nulls.join(" ") });
				throw new TypeError(`keys: claims are null: ${nulls.join(" ")}`);
			}
			return compactJws(encoder.encode(JSON.stringify(claims)), typ, key);
		},
		verify: async (token, typ, { algorithms } = {}): Promise<VerifyResult> => {
			const header = isCanonicalJws(token) ? headerOf(token) : undefined;
			if (!header) return { kind: "invalid", reason: "malformed" };
			if (header.typ !== typ) return { kind: "invalid", reason: "typ" };
			const key = typeof header.kid === "string" ? byKid.get(header.kid) : undefined;
			// By the key's own algorithm, never the header's: a key kept in the default ring, or in one
			// beside it, verifies nothing for a caller that names other algorithms.
			if (!key || !(algorithms ? algorithms.includes(key.alg) : byDefault.has(key))) {
				return { kind: "invalid", reason: "kid_unknown" };
			}
			if (expired(key, now)) return { kind: "invalid", reason: "kid_expired" };
			const payload = await signedPayload(token, key);
			if (!payload) return { kind: "invalid", reason: "signature" };
			const claims = claimsOf(payload);
			// Only a key holder can sign a payload that is not JSON; it is answered as a bad signature.
			if (claims === undefined) return { kind: "invalid", reason: "signature" };
			return { kind: "valid", claims: Object.freeze(claims) as Readonly<Record<string, unknown>> };
		},
	};
}

/** The access token type, however written: tokens alone signs and verifies it, through accessTokenSigning. */
const isAccessTokenType = (typ: string) =>
	(typ.split(";", 1)[0] ?? "")
		.trim()
		.toLowerCase()
		.replace(/^application\//, "") === "at+jwt";
const refusingAccessTokens = (typ: string) => {
	if (isAccessTokenType(typ)) {
		throw new TypeError("keys: an access token is signed and verified through accessTokenSigning");
	}
};

export function signer(rings: Rings, now: () => number, log: Log): Omit<Keys, "keySetPath"> {
	const { sign, verify, algorithms } = ringSigner(rings, now, log);
	const { signing, next } = rings.defaultRing;
	return {
		sign: async (claims, typ, by) => {
			refusingAccessTokens(typ);
			return sign(claims, typ, by);
		},
		verify: async (token, typ, by) => {
			refusingAccessTokens(typ);
			return verify(token, typ, by);
		},
		asymmetric: () => signing.alg !== "HS256",
		algorithm: () => signing.alg,
		nextAlgorithm: () => next?.alg,
		algorithms,
	};
}

/** Access tokens, signed and verified as `at+jwt` alone. */
export function accessSigner(rings: Rings, now: () => number, log: Log): AccessTokenSigning {
	const { sign, verify, algorithms } = ringSigner(rings, now, log);
	const written = new Set(
		allRings(rings)
			.flatMap(verifiersOf)
			.map(({ alg }) => alg),
	);
	return {
		sign: (claims, by) => sign(claims, "at+jwt", by),
		verify: (token, by) => verify(token, "at+jwt", by),
		algorithms,
		writtenAlgorithms: () => [...written],
	};
}
