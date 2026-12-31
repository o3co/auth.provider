import { contract } from "@mod/kernel";

export type VerifyResult =
	| { readonly kind: "valid"; readonly claims: Readonly<Record<string, unknown>> }
	| {
			readonly kind: "invalid";
			readonly reason: "malformed" | "typ" | "kid_unknown" | "kid_expired" | "signature";
	  };

/** Which current key signs: the one of the algorithm named; the default ring's where none is. */
export interface SignWith {
	readonly algorithm?: string | undefined;
}
/** Which keys verify: those of the algorithms named, in any ring; the default ring's where none are. */
export interface VerifyWith {
	readonly algorithms?: readonly string[] | undefined;
}

/** What is said of signatures without naming an algorithm is the default ring's. */
export interface Keys {
	/** True when signatures can be checked with a public key; false for a shared secret. */
	asymmetric(): boolean;
	/** The JWS `alg` signatures are made with (the current signing key's). */
	algorithm(): string;
	/** The JWS `alg` the next key will sign with, when the ring has one. */
	nextAlgorithm(): string | undefined;
	/** The JWS `alg` of every ring's current signing key, each once, in no promised order. */
	algorithms(): readonly string[];
	/** The path on `http`'s origin the public key set is published at. */
	keySetPath(): string;
	/** Naming an algorithm no current key signs with is the caller's TypeError. */
	sign(claims: Readonly<Record<string, unknown>>, typ: string, by?: SignWith): Promise<string>;
	/** A key not among those asked for is `kid_unknown`. */
	verify(token: string, typ: string, by?: VerifyWith): Promise<VerifyResult>;
}

export const keys = contract<Keys>("keys");

/** Signs and verifies access tokens (`at+jwt`) with the rings `keys` signs with, named as there. */
export interface AccessTokenSigning {
	sign(claims: Readonly<Record<string, unknown>>, by?: SignWith): Promise<string>;
	verify(token: string, by?: VerifyWith): Promise<VerifyResult>;
	/** As `keys` answers it. */
	algorithms(): readonly string[];
	/** The JWS `alg` of every key written in any ring, next and previous ones too, ended or not. */
	writtenAlgorithms(): readonly string[];
}

/** Taken by `tokens` alone, so no other module of a composition signs or verifies an access token. */
export const accessTokenSigning = contract<AccessTokenSigning>("keys.access-signing", {
	takenBy: ["tokens"],
});

// Deprecated here: `public-keys` owns them, and a caller takes them from it.
export {
	isCanonicalJws,
	isVerifyAlgorithm,
	type Jwk,
	type PemForm,
	publicJwk,
	publicMembers,
	publicPem,
	thumbprint,
	type VerifyAlgorithm,
	verifiesUnder,
	verifyAlgorithms,
} from "@mod/public-keys";
export { bearerToken, secretBytes } from "./secret/secret.ts";
