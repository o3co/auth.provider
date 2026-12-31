import { type ExternalJwt, externalJwt, type Policy, typOf } from "@mod/external-jwt";
import { issuer } from "@mod/issuer";
import { type BuildContext, Unavailable } from "@mod/kernel";
import { type Revocations, revocations } from "@mod/subject-revocation";
import { reasonOf, signerOf } from "../assertion/assertion.ts";
import { bindingOf } from "../clientless/clientless.ts";
import { meets } from "../conditions/conditions.ts";
import {
	type LinkedSubjects,
	linkedSubjects,
	type SignerKeys,
	type SignerProof,
	type SignerProofs,
	signerKeys,
} from "../contract.ts";
import { type IssuerEntry, selfIssuedOf } from "../issuers/issuers.ts";
import { type Limits, verifierPolicy } from "../policy/policy.ts";
import { contributedKeys } from "../signers.ts";
import { type DeclaredTypes, declaredTypesIn } from "./types.ts";

/** What the proofs are verified with. */
export interface ProofParts {
	readonly jwt: ExternalJwt;
	readonly issuers: readonly IssuerEntry[];
	readonly contributed: readonly SignerKeys[];
	readonly policyOf: (entry: IssuerEntry) => Policy;
	readonly declared: DeclaredTypes;
	readonly boundaries: Revocations;
	readonly skewMs: number;
	readonly resolver: LinkedSubjects | undefined;
	readonly now: () => number;
}

/** An entry whose signers can prove, with what tells their keys and subjects. */
interface Proving {
	readonly entry: IssuerEntry;
	readonly upstream: string;
	readonly keys: SignerKeys;
	readonly resolver: LinkedSubjects;
	/** Read by `signerOf`, as an issuer's signers are. */
	readonly thumbprint: boolean;
}

/** The entry as one whose signers can prove, or why it is none. */
function provingBy(
	entry: IssuerEntry,
	keys: SignerKeys | undefined,
	resolver: LinkedSubjects | undefined,
): Proving | string {
	const thumbprint = entry["subject-is-key-thumbprint"];
	if (entry.profile === "id-jag") return "its assertions are ID-JAGs";
	if (entry.upstream === undefined || resolver === undefined) return "its subject is not linked";
	if ("keys" in entry || "jwks-uri" in entry || keys === undefined)
		return "its keys are not contributed";
	if (keys.perSigner !== true && !thumbprint)
		return "its keys are not told to be each signer's own";
	return { entry, upstream: entry.upstream, keys, resolver, thumbprint };
}

const invalid = (reason: string): SignerProof => ({ kind: "invalid", reason });
const untrusted = invalid("untrusted signer");

/** The proofs of the trusted issuers' signers, checked by what the grant checks an assertion by, and more. */
export function signerProofsWith(p: ProofParts): SignerProofs {
	const contributed = new Map(p.contributed.map((keys) => [keys.issuer, keys]));
	const read = new Map(
		p.issuers.map((i) => [i.issuer, provingBy(i, contributed.get(i.issuer), p.resolver)]),
	);
	const proving = new Map(
		[...read].flatMap(([name, found]) => (typeof found === "string" ? [] : [[name, found]])),
	);
	const selfIssued = selfIssuedOf(p.issuers);
	const binding = bindingOf(p.issuers);
	return {
		proving: (name) => {
			const found = read.get(name) ?? "no trusted issuer has this name";
			return typeof found === "string" ? { kind: "refused", reason: found } : { kind: "proving" };
		},
		verify: async (proof, { typ, entries, maxLifetimeMs, holds, client }) => {
			// Undeclared, the grant would take the same JWT as an assertion.
			if (!p.declared.has(typ)) throw new TypeError("jwt-bearer: a proof's type not declared");
			// Compared with a number that is none, no lifetime would be too long.
			if (!(maxLifetimeMs > 0)) throw new TypeError("jwt-bearer: a proof's longest life not told");
			const named = signerOf(proof, proving, selfIssued);
			if (named === undefined || !entries.includes(named.entry)) return untrusted;
			// Before its keys are asked for: a JWT of another type is none of the caller's.
			if (named.typ !== typOf({ typ })) return untrusted;
			const { entry, upstream, keys, resolver, thumbprint } = named.of;
			const own = p.policyOf(entry);
			const longest = Math.min(maxLifetimeMs, own.maxLifetimeMs ?? maxLifetimeMs);
			const policy = { ...own, typ, maxLifetimeMs: longest };
			const found = await contributedKeys(p.jwt, keys, policy, thumbprint, named.signer, holds);
			if (found === undefined) return untrusted;
			const verified = await found.verifier.verify(proof);
			if (verified.kind === "unavailable") throw new Unavailable("jwt-bearer");
			if (verified.kind === "invalid") return invalid(reasonOf(verified));
			const { claims } = verified;
			// Made for this server alone, at a time it says.
			if (Array.isArray(claims.aud) && claims.aud.length !== 1) return invalid("wrong audience");
			if (typeof claims.iat !== "number") return invalid("missing or malformed claims");
			if (client !== undefined && binding.forAnother(entry, client))
				return invalid("assertion is for another client");
			if (entry.conditions && !meets(entry.conditions, claims))
				return invalid("assertion does not meet its issuer's conditions");
			const signer = named.signer.lookup;
			const linked = await resolver.subjectOf(upstream, signer);
			if (linked.kind !== "subject") return invalid("unknown subject");
			const { subject } = linked;
			// Widened by the section's skew, as the grant's comparison is.
			const madeAt = Math.min(claims.iat * 1000, p.now());
			const boundary = await p.boundaries.compare(subject, madeAt, "sessions", p.skewMs);
			if (boundary === "revoked") return invalid("assertion revoked");
			const hardware = found.answer.hardware === true;
			return { kind: "proved", entry: named.entry, signer, subject, hardware, claims };
		},
	};
}

/** The proofs over the assembly's keys, subjects and boundaries. */
export const signerProofsIn = async (
	c: BuildContext<Limits & { readonly issuers: readonly IssuerEntry[] }>,
): Promise<SignerProofs> => {
	const here = (await c.get(issuer)).url;
	return signerProofsWith({
		jwt: await c.get(externalJwt),
		issuers: c.section.issuers,
		contributed: await c.collect(signerKeys),
		// The issuer's URL alone: a proof is never sent to the token endpoint as itself.
		policyOf: (entry) => verifierPolicy(entry, c.section, { issuer: here, tokenEndpoint: here }),
		declared: await declaredTypesIn(c),
		boundaries: await c.get(revocations),
		skewMs: c.section["clock-skew"] * 1000,
		resolver: (await c.collect(linkedSubjects))[0],
		now: c.clock.now,
	});
};
