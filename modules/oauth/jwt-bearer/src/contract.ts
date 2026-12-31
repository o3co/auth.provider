import { typOf } from "@mod/external-jwt";
import { contract, extensionPoint } from "@mod/kernel";
import { type VerifyAlgorithm, verifyAlgorithms } from "@mod/public-keys";

/** A signing algorithm: an asymmetric one `keys` verifies. */
export type SignerAlgorithm = VerifyAlgorithm;

/** The signing algorithms the grant takes by default, one for each kind of key but ML-DSA's. */
export const algorithms = ["EdDSA", "ES256", "RS256"] as const satisfies readonly SignerAlgorithm[];

/** Every signing algorithm there is to take: the asymmetric ones `keys` verifies. */
export const takenAlgorithms: readonly SignerAlgorithm[] = verifyAlgorithms;

/** A public key as a JWK. */
export type SignerKey = Readonly<Record<string, unknown>>;

/**
 * The keys of the signers of one issuer, asked for each assertion it names. A signer is asked by
 * its `subject` (the assertion's `sub`; its key's thumbprint where the issuer's subject is one) and
 * the assertion's `kid`.
 */
export interface SignerKeys {
	/** The `iss` it answers for. */
	readonly issuer: string;
	/**
	 * Declared where it answers each signer's own keys alone: a key it answers for one subject is
	 * never answered for another. A promise of what it reads the keys from.
	 */
	readonly perSigner?: true;
	/**
	 * The signer's keys and the algorithms they take; none for a signer with no keys, unknown or
	 * revoked. Throws Unavailable when it cannot tell. Asked with a subject already well formed, and
	 * never kept between assertions.
	 */
	keysOf(signer: { readonly subject: string; readonly kid?: string }): Promise<
		| {
				readonly kind: "keys";
				readonly keys: readonly SignerKey[];
				readonly algorithms: readonly SignerAlgorithm[];
				/**
				 * Every one of these keys is held in hardware that does not give it out; left out, nothing
				 * is known of how they are kept. Told by `signerProofs` alone: the grant does not read it.
				 */
				readonly hardware?: true;
		  }
		| { readonly kind: "none" }
	>;
}

export const signerKeys = extensionPoint<SignerKeys>("jwt-bearer.signer-keys", {
	multiplicity: "keyed",
	keyOf: (keys) => keys.issuer,
});

/**
 * The type of the JWTs a module takes from a trusted issuer's signers as its own proofs, by their
 * header's `typ`. The grant takes none of that type as an assertion, so no such proof is ever worth a token.
 */
export interface SignerProofType {
	readonly typ: string;
}

export const signerProofTypes = extensionPoint<SignerProofType>("jwt-bearer.signer-proof-types", {
	multiplicity: "keyed",
	keyOf: ({ typ }) => typOf({ typ }) ?? "",
});

export type SignerProof =
	| {
			readonly kind: "proved";
			/** The trusted issuer whose signer it is: its `issuer`. */
			readonly entry: string;
			/** The subject the signer's keys were asked by. */
			readonly signer: string;
			/** The subject linked to the signer. */
			readonly subject: string;
			/** Whether every key of the signer it could verify with is told to be in hardware. */
			readonly hardware: boolean;
			readonly claims: Readonly<Record<string, unknown>>;
	  }
	| { readonly kind: "invalid"; readonly reason: string };

export interface SignerProofAsk {
	/** The type it must have, declared at `signerProofTypes`; an undeclared one throws a TypeError. */
	readonly typ: string;
	/** The trusted issuers whose signers may prove it. */
	readonly entries: readonly string[];
	/** The longest it may live, more than 0; an issuer's own shorter one narrows it. */
	readonly maxLifetimeMs: number;
	/**
	 * Which of the signer's keys may verify it, by JWK thumbprint as `public-keys`' `thumbprint`
	 * makes it; all where not given. Where none may, it is invalid.
	 */
	readonly holds?: (thumbprint: string) => boolean;
	/** The client it is for, which its issuer's `client` must allow; not given, that binds nothing. */
	readonly client?: string;
}

/** JWTs the trusted issuers' signers sign for another module than the grant. */
export interface SignerProofs {
	/** Whether an issuer's signers can prove, for a caller to refuse boot on one that cannot. */
	proving(
		entry: string,
	): { readonly kind: "proving" } | { readonly kind: "refused"; readonly reason: string };
	/**
	 * Checks one as the grant checks an assertion, and that it names this server's issuer alone and
	 * says when it was made. Uses nothing up: a caller that needs a proof once binds it to something
	 * taken once. Throws Unavailable when the keys, the subject or its boundary cannot be told.
	 */
	verify(proof: string, ask: SignerProofAsk): Promise<SignerProof>;
}

export const signerProofs = contract<SignerProofs>("jwt-bearer.signer-proofs");

/** The subject a linked issuer's verified signer stands for, by the IdP name its signers are known by. */
export interface LinkedSubjects {
	/** The contributing module's name, told where boot is refused. */
	readonly declaredBy: string;
	/** None where no subject is linked to the signer; throws Unavailable when it cannot tell. */
	subjectOf(
		upstream: string,
		sub: string,
	): Promise<{ readonly kind: "subject"; readonly subject: string } | { readonly kind: "none" }>;
}

/** Counted by jwt-bearer: one where an issuer is linked, any where none is. */
export const linkedSubjects = extensionPoint<LinkedSubjects>("jwt-bearer.subjects", {
	multiplicity: "many",
});

/** The linked issuers of the section, each with the IdP name (`upstream`) its signers are known by. */
export type LinkedIssuers = readonly { readonly upstream: string; readonly issuer: string }[];

export const linkedIssuers = contract<LinkedIssuers>("jwt-bearer.linked-issuers");

/** An assertion as its issuer's ledger is asked to use it up: its jti as sent, and how long it stays used. */
export interface SpendingAssertion {
	/** The `iss` as the assertion sent it. */
	readonly sentIssuer: string;
	/** As sent: 1 to 256 well-formed characters. */
	readonly jti: string;
	/** The assertion's `exp`, in ms. */
	readonly expiresAt: number;
	/** Until when it must stay used, in ms: its `exp`, the clock skew allowed, and a margin. */
	readonly keepUntil: number;
}

/**
 * One issuer's ledger of the assertions used up, shared with whatever else accepts them: in place of
 * the store, for that issuer's assertions alone.
 */
export interface JtiLedger {
	/** The `iss` it answers for: one of the section's `issuers`. */
	readonly issuer: string;
	/**
	 * Uses the assertion up: `first` where it was not used before, `replayed` where it was. Throws
	 * Unavailable when it cannot tell; one whose answer is lost may stay used. Asked once the
	 * assertion is verified and every check before issuing has passed.
	 */
	spend(assertion: SpendingAssertion): Promise<"first" | "replayed">;
}

export const jtiLedgers = extensionPoint<JtiLedger>("jwt-bearer.jti-ledgers", {
	multiplicity: "keyed",
	keyOf: (ledger) => ledger.issuer,
});

/**
 * What a delegate makes of an assertion it checked by its own rules: the account it is for, when it
 * was made and ends (ms), the clients of this provider it is for, and the digest of a key its holder
 * must prove (`BASE64URL(SHA-256(jkt))`).
 */
export type DelegatedCheck =
	| {
			readonly kind: "valid";
			readonly subject: string;
			readonly issuedAt: number;
			/** Epoch ms, where the delegate compared its subject's boundary; the token stands no later than it. */
			readonly standingAt?: number;
			readonly expiresAt: number;
			readonly clients: readonly [string, ...string[]];
			readonly holderDigest?: string;
	  }
	| { readonly kind: "invalid" };

/**
 * Assertions another module checks by its own rules, for issuers the section's `delegated-issuers`
 * names. Their audience is an app, never this server, so RFC 7523 §3 does not hold: jwt-bearer reads
 * neither their audience nor their `jti`, and leaves their single use to the delegate.
 */
export interface DelegatedAssertions {
	/** The contributing module's name, told where boot is refused. */
	readonly declaredBy: string;
	/** The `iss` values it checks, each as sent. */
	readonly issuers: readonly string[];
	/** Checks signature, audience, times and subject; throws Unavailable when it cannot tell. */
	check(assertion: string): Promise<DelegatedCheck>;
	/**
	 * Uses the assertion up: `spent` the first time, `replayed` after. Throws Unavailable when it cannot
	 * tell; one whose answer is lost may stay used. Asked once every check before issuing has passed.
	 */
	spend(assertion: string): Promise<"spent" | "replayed">;
}

/** Counted by jwt-bearer: exactly one for each delegated issuer. */
export const delegatedAssertions = extensionPoint<DelegatedAssertions>(
	"jwt-bearer.delegated-assertions",
	{ multiplicity: "many" },
);

export * from "./store.ts";
