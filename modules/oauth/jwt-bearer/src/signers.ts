import type { ExternalJwt, JwksSource, PemKey, Policy, Verifier } from "@mod/external-jwt";
import { isUnavailable, Unavailable } from "@mod/kernel";
import { thumbprint as keyThumbprint, publicPem } from "@mod/public-keys";
import {
	type SignerAlgorithm,
	type SignerKey,
	type SignerKeys,
	takenAlgorithms,
} from "./contract.ts";

/** A JWK thumbprint's shape (RFC 7638, SHA-256): 43 characters of base64url. */
export const isThumbprint = (value: string) => /^[A-Za-z0-9_-]{43}$/.test(value);

/**
 * An assertion's signer, read unverified: `lookup`, the subject its keys are asked by (its key's
 * thumbprint where its issuer says so); `expectedSub`, the `sub` its signature must hold; `kid`.
 */
export interface Signer {
	readonly lookup: string;
	readonly expectedSub: string;
	readonly kid: string | undefined;
}

/** What a signer's assertions are verified by. */
export interface SignerReading {
	readonly verifier: Verifier;
	/** The thumbprints (RFC 7638, SHA-256) of the keys that are this signer's own; none where no key is told to be. */
	readonly own: readonly string[];
}

/** One issuer's signers: what reads an assertion's signer, picked before anything is verified. */
export interface Signers {
	/** Whether a signer's subject is its signing key's JWK thumbprint. */
	readonly thumbprint: boolean;
	/** None where no key is known for the signer; throws Unavailable where that cannot be told. */
	readingFor(signer: Signer): Promise<SignerReading | undefined>;
}

/**
 * Whether an issuer's signers each have keys of their own: their subject names their key, or the
 * keys are contributed by a module that declares so.
 */
export const eachSignersOwn = (thumbprint: boolean, contributed: SignerKeys | undefined) =>
	thumbprint || contributed?.perSigner === true;

const thumbprintOf = (jwk: SignerKey) => keyThumbprint(jwk).catch(() => undefined);

/** Keys written in the section; with thumbprints, each key verifies only the subject that is its own. */
export async function writtenSigners(
	jwt: ExternalJwt,
	keys: readonly PemKey[],
	policy: Policy,
	thumbprint: boolean,
): Promise<Signers> {
	if (!thumbprint) {
		const reading = { verifier: jwt.verifierOf({ pem: keys }, policy), own: [] };
		return { thumbprint, readingFor: async () => reading };
	}
	const byThumbprint = new Map<string, SignerReading>();
	for (const key of keys) {
		const read = publicPem(key.pem);
		const own = read && (await keyThumbprint(read).catch(() => undefined));
		if (own)
			byThumbprint.set(own, { verifier: jwt.verifierOf({ pem: [key] }, policy), own: [own] });
	}
	return { thumbprint, readingFor: async (signer) => byThumbprint.get(signer.lookup) };
}

/** A key set fetched from its URL. */
export function fetchedSigners(jwt: ExternalJwt, jwks: JwksSource, policy: Policy): Signers {
	const reading = { verifier: jwt.verifierOf({ jwks }, policy), own: [] };
	return { thumbprint: false, readingFor: async () => reading };
}

type SignerKeysAnswer = Extract<Awaited<ReturnType<SignerKeys["keysOf"]>>, { kind: "keys" }>;

const taken = (given: unknown): given is readonly SignerAlgorithm[] =>
	Array.isArray(given) && given.every((a) => (takenAlgorithms as readonly unknown[]).includes(a));

/**
 * The verifier over the keys a module contributes for a signer, the subject checked against the
 * verified one, the answer they came in and which are the signer's own; none where it has none to
 * verify with. With `holds`, only keys it takes by their thumbprint.
 */
export async function contributedKeys(
	jwt: ExternalJwt,
	keys: SignerKeys,
	policy: Policy,
	thumbprint: boolean,
	{ lookup, expectedSub, kid }: Signer,
	holds?: (thumbprint: string) => boolean,
): Promise<(SignerReading & { readonly answer: SignerKeysAnswer }) | undefined> {
	const asked = async () => {
		try {
			return await keys.keysOf({ subject: lookup, ...(kid === undefined ? {} : { kid }) });
		} catch (error) {
			throw isUnavailable(error) ? error : new Unavailable("jwt-bearer");
		}
	};
	const answer = await asked();
	if (answer?.kind === "none") return undefined;
	if (answer?.kind !== "keys" || !Array.isArray(answer.keys) || !taken(answer.algorithms)) {
		throw new Unavailable("jwt-bearer");
	}
	const chosen: SignerKey[] = [];
	const thumbprints: string[] = [];
	const theirs = eachSignersOwn(thumbprint, keys);
	for (const key of answer.keys) {
		const own = theirs || holds ? await thumbprintOf(key) : undefined;
		if (thumbprint && own !== lookup) continue;
		if (holds && (own === undefined || !holds(own))) continue;
		chosen.push(key);
		if (theirs && own !== undefined) thumbprints.push(own);
	}
	// Taken under what both the answer and the issuer's policy take; none, and the keys are no keys.
	const both = answer.algorithms.filter((a) => policy.algorithms.includes(a));
	if (chosen.length === 0 || both.length === 0) return undefined;
	const expect = { ...policy.expect, sub: expectedSub };
	const verifier = jwt.verifierOf({ inline: chosen }, { ...policy, algorithms: both, expect });
	return { verifier, answer, own: thumbprints };
}

/** Keys a module contributes, asked for each assertion. */
export const contributedSigners = (
	jwt: ExternalJwt,
	keys: SignerKeys,
	policy: Policy,
	thumbprint: boolean,
): Signers => ({
	thumbprint,
	readingFor: (signer) => contributedKeys(jwt, keys, policy, thumbprint, signer),
});
