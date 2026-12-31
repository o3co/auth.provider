import { hintReaders } from "@mod/authorize";
import { claimScopes, claimsSelections } from "@mod/claims-selection";
import { documentCopies } from "@mod/client-documents";
import { metadataSections } from "@mod/clients";
import { idTokens } from "@mod/code-grant";
import { issuer, metadata } from "@mod/issuer";
import { contract, defineModule, setting } from "@mod/kernel";
import { keys } from "@mod/keys";
import { isVerifyAlgorithm } from "@mod/public-keys";
import { type SubjectAttributes, subjectAttributes } from "@mod/subject-attributes";
import { userAttribute } from "@mod/users";
import { z } from "zod";
import { algsChosen, clientCopyOf, clientSectionOf, type IdTokenAlgs, requiredAlg } from "./alg.ts";
import { claimsOf, scopeOfClaim, tableClaims, tableScopes } from "./claims/table.ts";
import { idTokenAlgOf, idTokenHints, type ReleasedClaims, releasedClaims } from "./contract.ts";
import { hintReaderOf, hintsOver } from "./hints/hints.ts";

const section = z.strictObject({
	"id-token-lifetime": setting
		.duration("s")
		.pipe(z.number().int().min(60).max(86_400))
		.prefault("1h")
		.describe("How long an ID token lasts: a duration with a unit, e.g. 1h."),
	"id-token-alg": z
		.string()
		.refine(isVerifyAlgorithm, "a JWS algorithm")
		.prefault(requiredAlg)
		.describe(
			"The JWS algorithm ID tokens are signed with, which `keys` must sign with: RS256 unless written. Another warns at each start, as OpenID Connect Discovery 1.0 §3 has RS256 listed.",
		),
	"id-token-algorithms": z
		.array(z.string().refine(isVerifyAlgorithm, "a JWS algorithm"))
		.optional()
		.describe(
			"The JWS algorithms ID tokens may be signed with, `id-token-alg` among them, each one a current key in `keys` signs with: a client's `id-token-alg` may name any of them, and the metadata lists them. An ID token given back as a hint is taken under any of them, so logout is as strong as the weakest. Not written, `id-token-alg` alone, which `keys.signing` must then sign with.",
		),
});

/** The algorithms ID tokens are signed with, the operator's, checked against keys once each boot. */
const idTokenAlgs = contract<IdTokenAlgs>("oidc.id-token-algs");
/** oidc's own part of a client's record. */
const clientSection = contract<ReturnType<typeof clientSectionOf>>("oidc.client-section");

const nothing = Object.freeze({});

/** The scope that brings an ID token; it releases no claims of its own, so it is not in the table. */
const openid = "openid";

// Read on each request, from whichever source subject-attributes answers with. Only what users
// vouches for may say the email is verified: an upstream verified an address it controls, which
// need not be this user's, so its word on that is left out.
const releasedOver = (read: SubjectAttributes): ReleasedClaims => ({
	of: async (subject, scope, handle, asked) => {
		const found = await read.of(subject, handle);
		if (found.kind === "unknown") return nothing;
		const { [userAttribute.emailVerified]: _, ...unvouched } = found.attributes;
		return claimsOf(found.vouched ? found.attributes : unvouched, scope, asked);
	},
});

export default defineModule(
	{
		name: "oidc",
		replicaSafe: true,
		section,
		takes: [subjectAttributes, keys, issuer, claimsSelections],
	},
	(m) => [
		m.provide(idTokenAlgs).by(async (c) => {
			const signer = await c.get(keys);
			const chosen = algsChosen(c.section, signer);
			if ("reason" in chosen) return c.refuse(chosen.where, chosen.reason);
			const { byDefault, all, listed } = chosen;
			if (byDefault !== requiredAlg) {
				c.log.warn("oidc.id_token_alg_not_rs256", { alg: byDefault });
			}
			// Not refused: a rotation to another algorithm publishes its key as the next one first.
			const signed = signer.algorithm();
			const next = signer.nextAlgorithm();
			if (next !== undefined && next !== signed && all.includes(signed)) {
				c.log.warn("oidc.next_key_alg_differs", {
					reason: listed
						? `keys.next signs with ${next}, not keys.signing's ${signed}, which oidc.id-token-algorithms names: when it becomes keys.signing, move the ${signed} key to a ring of keys.rings with it, or take ${signed} out of oidc.id-token-algorithms and oidc.id-token-alg`
						: `keys.next signs with ${next}, not oidc.id-token-alg's ${signed}: when it becomes keys.signing, set id-token-alg to ${next} with it`,
				});
			}
			return chosen;
		}),
		m.provide(clientSection).by(async (c) => clientSectionOf(await c.get(idTokenAlgs))),
		m.provide(idTokenAlgOf).by(async (c) => {
			const { byDefault } = await c.get(idTokenAlgs);
			const section = await c.get(clientSection);
			return (client) => client.section(section)["id-token-alg"] ?? byDefault;
		}),
		m.contribute(metadataSections).by((c) => c.get(clientSection)),
		m.contribute(documentCopies).by(async (c) => clientCopyOf(await c.get(clientSection))),
		m.provide(releasedClaims).by(async (c) => releasedOver(await c.get(subjectAttributes))),
		m.provide(idTokenHints).by(async (c) => {
			const { all, listed } = await c.get(idTokenAlgs);
			return hintsOver({
				keys: await c.get(keys),
				issuer: (await c.get(issuer)).url,
				...(listed ? { algorithms: all } : {}),
			});
		}),
		m.contribute(hintReaders).by(async (c) => hintReaderOf(await c.get(idTokenHints))),
		m.contribute(idTokens).by(async (c) => {
			const algOf = await c.get(idTokenAlgOf);
			const signer = await c.get(keys);
			const issuerUrl = (await c.get(issuer)).url;
			const lifetime = c.section["id-token-lifetime"];
			const released = releasedOver(await c.get(subjectAttributes));
			const selections = await c.get(claimsSelections);
			return {
				scope: openid,
				make: async (r) => {
					// The redemption's pinned selection; one whose pin is gone fails, never released unconstrained.
					const selection = await selections.forCode(r.redemption);
					const claims = await released.of(r.subject, r.scope, r.session, selection?.idToken);
					const iat = Math.floor(c.clock.now() / 1000);
					return signer.sign(
						{
							// First, so no table claim can stand for one set below.
							...claims,
							iss: issuerUrl,
							sub: r.subject,
							aud: r.clientId,
							azp: r.clientId,
							iat,
							exp: iat + lifetime,
							// An authentication time nobody vouches for is never claimed.
							...(r.authenticatedAtUnknown
								? {}
								: { auth_time: Math.min(iat, Math.floor(r.authenticatedAt / 1000)) }),
							amr: [...r.amr],
							// OpenID Connect Front-Channel and Back-Channel Logout 1.0: the session's handle, which never lets anyone into it.
							sid: r.session,
							...(r.nonce !== undefined ? { nonce: r.nonce } : {}),
							...(r.acr !== undefined ? { acr: r.acr } : {}),
						},
						"JWT",
						{ algorithm: algOf(r.client) },
					);
				},
			};
		}),
		// The table's scopes, so a claims request's names are selected by them.
		m.contribute(claimScopes).by(() => ({ scopeOf: scopeOfClaim })),
		m
			.contribute(metadata)
			.by(() => ({ name: "scopes_supported", value: [openid, ...tableScopes] })),
		// The claims about the user (OpenID Connect Core §5.1): `sub`, and those the table can release.
		m.contribute(metadata).by(() => ({ name: "claims_supported", value: ["sub", ...tableClaims] })),
		// `sub` is the user's subject, the same for every client.
		m.contribute(metadata).by(() => ({ name: "subject_types_supported", value: ["public"] })),
		m.contribute(metadata).by(async (c) => ({
			name: "id_token_signing_alg_values_supported",
			value: [...(await c.get(idTokenAlgs)).all],
		})),
	],
);
