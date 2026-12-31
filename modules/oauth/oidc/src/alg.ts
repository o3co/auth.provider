import type { DocumentCopy } from "@mod/client-documents";
import type { Section } from "@mod/clients";
import type { Keys } from "@mod/keys";
import { z } from "zod";

/** OpenID Discovery 1.0 §3: the algorithm `id_token_signing_alg_values_supported` must include. */
export const requiredAlg = "RS256";

/** The section's settings that choose the algorithms. */
export interface AlgSettings {
	readonly "id-token-alg": string;
	readonly "id-token-algorithms"?: readonly string[] | undefined;
}
/** The algorithms ID tokens are signed with. */
export interface IdTokenAlgs {
	/** Where a client names none. */
	readonly byDefault: string;
	/** Those a client may name, `byDefault` among them. */
	readonly all: readonly string[];
	/** Whether the operator listed them; else they are the default ring's. */
	readonly listed: boolean;
}
type Choice = IdTokenAlgs | { readonly where: string; readonly reason: string };

/** The settings' choice, or why `keys` cannot hold it, by the settings' paths alone. */
export function algsChosen(
	section: AlgSettings,
	signer: Pick<Keys, "algorithm" | "algorithms" | "asymmetric">,
): Choice {
	const byDefault = section["id-token-alg"];
	const all = section["id-token-algorithms"];
	if (all === undefined) {
		// ID tokens are checked by others with the public key; a shared secret could forge them.
		if (!signer.asymmetric()) {
			return { where: "oidc", reason: "ID tokens need an asymmetric signing key" };
		}
		if (byDefault !== signer.algorithm()) {
			return {
				where: "oidc.id-token-alg",
				reason:
					"keys.signing.alg is not oidc.id-token-alg: give keys.signing a key of the algorithm oidc.id-token-alg names, or set oidc.id-token-alg to keys.signing.alg",
			};
		}
		return { byDefault, all: [byDefault], listed: false };
	}
	const where = "oidc.id-token-algorithms";
	const current = signer.algorithms();
	const unsigned = all.findIndex((alg) => !current.includes(alg));
	if (unsigned !== -1) {
		return {
			where: `${where}.${unsigned}`,
			reason: "neither keys.signing nor the signing key of any of keys.rings has this algorithm",
		};
	}
	if (!all.includes(byDefault)) return { where, reason: "oidc.id-token-alg is not among them" };
	if (new Set(all).size < all.length) return { where, reason: "names an algorithm twice" };
	return { byDefault, all, listed: true };
}

/** What a client registers of its ID tokens. */
export interface ClientIdTokens {
	readonly "id-token-alg"?: string | undefined;
}

/**
 * The client section, under the algorithms ID tokens are signed with: a client naming another is
 * refused by its schema, so at boot for a registered one and when a source's record is read for
 * any other, by `clients`' refusals.
 */
export function clientSectionOf({ all, listed }: IdTokenAlgs): Section<ClientIdTokens> {
	return {
		name: "oidc",
		schema: z.strictObject({
			"id-token-alg": z
				.string()
				.refine(
					(named) => all.includes(named),
					listed
						? "no algorithm of oidc.id-token-algorithms"
						: "ID tokens are signed with oidc.id-token-alg alone",
				)
				.optional()
				.describe(
					"The JWS algorithm the client's ID tokens are signed with (`id_token_signed_response_alg`): one of `oidc.id-token-algorithms`, or `oidc.id-token-alg` alone where that is not written; another is refused. `oidc.id-token-alg` where not given.",
				),
		}),
	};
}

/** The section's copy from a client's metadata document, for `client-documents`' `documentCopies`. */
export const clientCopyOf = (section: Section<ClientIdTokens>): DocumentCopy => ({
	section,
	reads: ["id_token_signed_response_alg"],
	copy: (document) => {
		const alg = document.id_token_signed_response_alg;
		return alg === undefined ? undefined : { value: { "id-token-alg": alg } };
	},
});
