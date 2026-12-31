import { type Audit, audit, declaredAudit } from "@mod/audit";
import { clientAllowance } from "@mod/client-allowance";
import type { Grant, GrantOutcome } from "@mod/grants";
import { issuer } from "@mod/issuer";
import { type BuildContext, Unavailable } from "@mod/kernel";
import { type Passkeys, passkeys } from "@mod/passkeys";
import { type Lineage, lineage } from "@mod/refresh";
import { type SubjectRevocation, subjectRevocation } from "@mod/subject-revocation";
import { type Users, users } from "@mod/users";
import { type Asking, askingIn } from "../answering/answering.ts";
import events from "../audit-events.ts";
import { passkeyAmr, webauthnGrantType } from "../contract.ts";
import { evidenceIn, evidenceTakes, type Judge } from "../evidence/evidence.ts";
import { requesterFor } from "../requester.ts";
import type { Settings } from "../section.ts";

type Refusal = Extract<Awaited<ReturnType<Passkeys["assert"]>>, { kind: "refused" }>["reason"];

/** Each refusal of `passkeys`, as the audit records it. */
const reasons: Readonly<Record<Refusal, string>> = {
	malformed: "assertion_malformed",
	challenge: "challenge_invalid",
	origin: "origin_not_allowed",
	"top-origin": "top_origin_not_allowed",
	rp: "rp_mismatch",
	algorithm: "algorithm_not_allowed",
	signature: "signature_invalid",
	"sign-count": "sign_count_not_increased",
	"user-handle": "user_handle_mismatch",
	"user-verification": "user_verification_missing",
	"backup-eligibility": "backup_eligibility_changed",
	"unknown-credential": "credential_unknown",
	"no-user-handle": "user_handle_missing",
	raced: "sign_count_raced",
};

const invalidGrant = (description: string): GrantOutcome => ({
	kind: "error",
	error: "invalid_grant",
	description,
});

export interface LoginParts {
	readonly passkeys: Passkeys;
	readonly lineage: Lineage;
	readonly revocation: SubjectRevocation;
	readonly users: Pick<Users, "bySubject">;
	readonly evidence: Judge;
	readonly asking: Asking;
	readonly audit: Pick<Audit, "record">;
	readonly issuer: string;
}

/** What `passkeyGrantIn` takes from the build context, beside what `answering` does. */
export const grantTakes = [
	passkeys,
	lineage,
	subjectRevocation,
	users,
	audit,
	issuer,
	...evidenceTakes,
] as const;

/** The grant over the contracts the assembly gives. */
export const passkeyGrantIn = async (c: BuildContext<Settings>) =>
	passkeyGrant({
		passkeys: await c.get(passkeys),
		lineage: await c.get(lineage),
		revocation: await c.get(subjectRevocation),
		users: await c.get(users),
		evidence: await evidenceIn(c),
		asking: await askingIn(c),
		audit: await c.get(audit),
		issuer: (await c.get(issuer)).url,
	});

/** The passkey login grant: an assertion of a kept passkey for the client's tokens. */
export function passkeyGrant(p: LoginParts): Grant {
	return {
		grantType: webauthnGrantType,
		readsAmbient: "none",
		bodies: ["json"],
		handle: async (input) => {
			const { client, param, value, binding, issue } = input;
			// One answer for every refusal, so it never tells whether a credential is registered.
			const notAccepted = (reason: string) => {
				declaredAudit(p.audit, events).record("passkey.login.refused", {
					attributes: { client: client.id, reason },
				});
				return invalidGrant("passkey assertion not accepted");
			};
			const assertion = value("assertion");
			if (assertion === undefined) {
				return { kind: "error", error: "invalid_request", description: "assertion is required" };
			}
			if (typeof assertion !== "object" || assertion === null || Array.isArray(assertion)) {
				return invalidGrant("assertion must be an object");
			}
			const acrOf = p.asking(value);
			if (acrOf === "mistyped") {
				return {
					kind: "error",
					error: "invalid_request",
					description: "acr_values must be a string",
				};
			}
			const asserted = await p.passkeys.assert(assertion, requesterFor(client.id));
			if (asserted.kind === "refused") return notAccepted(reasons[asserted.reason]);
			// The authentication time is when the challenge was made.
			const { subject, challengedAt: authenticatedAt } = asserted;
			const allowed = clientAllowance.allowedIssuance(client, param("scope"), p.issuer);
			if (allowed.kind === "error") return allowed;
			const { scope, audience } = allowed;
			if ((await p.revocation.check(subject, authenticatedAt)) === "revoked") {
				return notAccepted("authentication_revoked");
			}
			const known = await p.users.bySubject(subject);
			if (known.kind === "unanswerable") throw new Unavailable("users");
			if (known.kind !== "user") return notAccepted("unknown_user");
			const judged = await p.evidence(input, asserted);
			if (judged.kind === "refused") return notAccepted("evidence_refused");
			const amr = [...passkeyAmr, ...judged.added];
			const acr = acrOf(amr);
			// The holder is known only once `passkeys` has taken the challenge, so `issue` alone asks.
			// issue binds the access token itself; the family is handed the binding here.
			const issued = await issue({
				subject,
				issuedTo: client.id,
				audience,
				scope,
				amr,
				...(acr === undefined ? {} : { acr }),
				authenticatedAt,
				// Tied to no session, the token stands from the time its boundary was compared with.
				standingAt: authenticatedAt,
			});
			if (issued.kind === "refused") return issued;
			const { access } = issued;
			// What evidence proves holds for the request that carried it; a family would go on saying it.
			const refreshToken =
				judged.added.length > 0
					? undefined
					: await p.lineage.start({
							client,
							subject,
							scope,
							audience,
							authenticatedAt,
							amr,
							...(acr === undefined ? {} : { acr }),
							...(binding ? { binding } : {}),
							access: { id: access.id, expiresAt: access.expiresAt },
						});
			return {
				kind: "issued",
				body: {
					access_token: access.token,
					token_type: access.tokenType,
					expires_in: access.expiresIn,
					...(refreshToken ? { refresh_token: refreshToken } : {}),
					scope: scope.join(" "),
				},
			};
		},
	};
}
