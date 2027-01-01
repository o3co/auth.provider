import { type Reason, typOf } from "@mod/external-jwt";
import { Unavailable } from "@mod/kernel";
import { isWellFormedSubject } from "@mod/users";
import { decodeJwt, decodeProtectedHeader } from "jose";
import { z } from "zod";
import { isThumbprint, type Signer, type Signers } from "../signers.ts";

export type Checked =
	| {
			readonly kind: "valid";
			/** The trusted issuer whose assertion it is read as. */
			readonly entry: string;
			/** The `iss` as sent: the entry's, or a self-issued signer's own name. */
			readonly sentIssuer: string;
			/** The signer it stands for: its `sub`, or a self-issued signer's thumbprint. */
			readonly subject: string;
			readonly jti: string;
			/** The thumbprints of its signer's own keys, as its issuer's signers tell them. */
			readonly ownKeys: readonly string[];
			readonly expiresAt: number;
			/** When it says it was made (epoch ms); none when it does not say. */
			readonly issuedAt?: number;
			/** Its header and every claim, as the verifier answered them: verified, frozen. */
			readonly header: Readonly<Record<string, unknown>>;
			readonly claims: Readonly<Record<string, unknown>>;
	  }
	| { readonly kind: "invalid"; readonly reason: string };

/** external-jwt's reasons, in this grant's words. */
const said: Readonly<Record<Reason, string>> = {
	malformed: "malformed assertion",
	algorithm: "algorithm not taken",
	"no-key": "untrusted signer",
	"ambiguous-key": "untrusted signer",
	signature: "untrusted signer",
	expired: "expired",
	"not-yet": "not yet valid",
	"future-iat": "issued in the future",
	"too-long": "lives too long",
	issuer: "untrusted signer",
	audience: "wrong audience",
	subject: "wrong subject",
};

/** Text of 1 to 256 well-formed characters: what a `jti` (a store key) and a `kid` (sent to a ledger) must be. */
const bounded = z
	.string()
	.min(1)
	.max(256)
	.refine((s) => s.isWellFormed());

const claimsShape = z.object({ sub: z.string().min(1), jti: bounded });

/** A trusted issuer that takes self-issued signers, by the prefix of their names. */
export interface SelfIssued {
	readonly prefix: string;
	readonly issuer: string;
}

/** The issuer whose self-issued signer an `iss` names, and that signer's thumbprint; none for any other. */
const selfIssuedBy = (iss: string, prefixes: readonly SelfIssued[]) => {
	for (const { prefix, issuer } of prefixes) {
		// Compared as written: no case folding, decoding or normalization.
		const rest = iss.startsWith(prefix) ? iss.slice(prefix.length) : undefined;
		if (rest !== undefined && isThumbprint(rest)) return { issuer, thumbprint: rest };
	}
	return undefined;
};

/** A signer as a JWT names it, read unverified: the trusted issuer it is one of, and how its keys are asked. */
export interface NamedSigner<T> {
	readonly entry: string;
	/** What is kept of that issuer. */
	readonly of: T;
	/** The `iss` as sent. */
	readonly sentIssuer: string;
	/** Its header's type, as `typOf` reads one. */
	readonly typ: string | undefined;
	readonly signer: Signer;
}

/** The signer a JWT names among the trusted issuers', its shape checked; none for any other. */
export function signerOf<T extends { readonly thumbprint: boolean }>(
	jwt: string,
	trusted: ReadonlyMap<string, T>,
	prefixes: readonly SelfIssued[],
): NamedSigner<T> | undefined {
	let named: Readonly<Record<"iss" | "sub" | "kid" | "typ", unknown>>;
	try {
		const { iss, sub } = decodeJwt(jwt);
		const header = decodeProtectedHeader(jwt);
		named = { iss, sub, kid: header.kid, typ: typOf(header) };
	} catch {
		// Not read as a JWT: refused as any other before the signature.
		return undefined;
	}
	const { iss: sentIssuer, sub, kid } = named;
	// An issuer is a string, never coerced to one.
	if (typeof sentIssuer !== "string") return undefined;
	// The issuer it names, or the one whose prefix names it a self-issued signer.
	const own = trusted.has(sentIssuer) ? undefined : selfIssuedBy(sentIssuer, prefixes);
	const entry = own?.issuer ?? sentIssuer;
	const of = trusted.get(entry);
	if (!of || !isWellFormedSubject(sub)) return undefined;
	// Read unverified, so bounded before it reaches a key source.
	if (kid !== undefined && !bounded.safeParse(kid).success) return undefined;
	// A self-issued signer names itself as both; any other's subject is a thumbprint where its issuer says so.
	if (own ? sub !== sentIssuer : of.thumbprint && !isThumbprint(sub)) return undefined;
	// The signer as each use reads it: asked for, expected in the signature, and stood for.
	const lookup = own ? own.thumbprint : sub;
	const signer = { lookup, expectedSub: sub, kid: kid as string | undefined };
	return { entry, of, sentIssuer, typ: named.typ as string | undefined, signer };
}

/** Why a JWT the verifier found invalid is refused: in words of its own only once the signature held. */
export const reasonOf = (verified: { readonly reason: Reason; readonly signed?: true }): string =>
	verified.signed ? said[verified.reason] : "untrusted signer";

/**
 * Checks everything but single use: the signer is read unverified, its subject's shape checked,
 * and only then are its keys looked up, among the signers of the issuer the assertion names.
 * Every refusal before the signature holds answers alike, so the answer tells nothing of which
 * signers have keys; one after keeps its own words.
 */
export async function check(
	assertion: string,
	trusted: ReadonlyMap<string, Signers>,
	prefixes: readonly SelfIssued[] = [],
): Promise<Checked> {
	const invalid = (reason: string) => ({ kind: "invalid", reason }) as const;
	const untrusted = invalid("untrusted signer");
	const named = signerOf(assertion, trusted, prefixes);
	// An access token (RFC 9068) is no assertion, whoever signed it and whatever its aud names.
	if (named === undefined || named.typ === "at+jwt") return untrusted;
	const { entry, of: signers, sentIssuer, signer: asked } = named;
	const reading = await signers.readingFor(asked);
	if (!reading) return untrusted;
	const verified = await reading.verifier.verify(assertion);
	if (verified.kind === "unavailable") throw new Unavailable("jwt-bearer");
	if (verified.kind === "invalid") return invalid(reasonOf(verified));
	const parsed = claimsShape.safeParse(verified.claims);
	if (!parsed.success) return invalid("missing or malformed claims");
	if (parsed.data.sub !== asked.expectedSub) return invalid("wrong subject");
	// The verifier read `iat`, where given, as a number.
	const iat = verified.claims.iat;
	return {
		kind: "valid",
		entry,
		sentIssuer,
		subject: asked.lookup,
		jti: parsed.data.jti,
		ownKeys: reading.own,
		expiresAt: Number(verified.claims.exp) * 1000,
		...(typeof iat === "number" ? { issuedAt: iat * 1000 } : {}),
		header: verified.header,
		claims: verified.claims,
	};
}
