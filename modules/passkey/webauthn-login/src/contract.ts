import type { GrantInput } from "@mod/grants";
import { extensionPoint } from "@mod/kernel";
import type { Registrar } from "@mod/passkeys";

export const webauthnGrantType = "urn:o3co:oauth:grant-type:webauthn";

/**
 * The amr a passkey login gives by itself, whatever the authenticator's flags: possession of the key
 * alone, how the key is kept unsaid (OpenID Connect EAP ACR Values), as no attestation is asked.
 */
export const passkeyAmr = ["pop"] as const;

/** What the assertion beside the evidence showed, once `passkeys` accepted it. */
export interface Asserted {
	readonly subject: string;
	/** The challenge it answered, in canonical form. */
	readonly challenge: string;
	readonly userVerified: boolean;
	/** Through whom its passkey was registered; none where it was registered through none. */
	readonly registrar?: Registrar;
}

export type EvidenceVerdict =
	/** What the request proves more, all of it among the evidence's `adds`. */
	| { readonly kind: "adds"; readonly amr: readonly string[] }
	/** It holds, and proves nothing more: the login goes on as one without it. */
	| { readonly kind: "none" }
	/** The login is refused. `reason` is audited: one of the contributor's own fixed words, nothing the request sent. */
	| { readonly kind: "refused"; readonly reason: string };

/** More that a passkey login's request can prove, in a member of its body beside the assertion. */
export interface PasskeyEvidence {
	/** The member it reads: none the grant reads itself, which refuses boot, nor one the token endpoint reads. */
	readonly member: string;
	/** Every amr value it may add, beside `pop`. */
	readonly adds: readonly string[];
	/**
	 * Asked only where the request has the member, with it as sent, and only once the assertion, the
	 * scope, the revocation boundary and the user hold. Throws Unavailable when it cannot tell.
	 */
	judge(
		value: unknown,
		asserted: Asserted,
		request: Pick<GrantInput, "client" | "binding">,
	): Promise<EvidenceVerdict>;
}

export const passkeyEvidence = extensionPoint<PasskeyEvidence>("webauthn-login.passkey-evidence", {
	multiplicity: "keyed",
	keyOf: (evidence) => evidence.member,
});
