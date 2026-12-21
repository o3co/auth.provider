import { randomBytes } from "node:crypto";
import { type NewPart, onNew } from "@mod/conformance";
import { type SecondFactorPart, secondFactorArea } from "./area.ts";

/** No proof asked before a first binding: a value `mfa-binding-proof` warns of at every start. */
const unasked = { "mfa-binding-proof": { mode: "never" } };

/** The sections under which an app composing `modules` asks no proof before a first binding; none where it composes no `mfa-binding-proof`. */
export const bindingProofUnasked = (
	modules: readonly string[],
): Readonly<Record<string, Readonly<Record<string, unknown>>>> =>
	modules.includes("@mod/mfa-binding-proof") ? unasked : {};

const setUp = (part: SecondFactorPart): NewPart => ({
	modules: [
		"@mod/seal",
		"@mod/mfa",
		"@mod/mfa-binding-proof",
		"@mod/mfa-flows",
		"@mod/mfa-management",
		"@mod/mfa-totp",
		"@mod/mfa-recovery",
		// The wordings are mfa-email's and mfa-email-proof's default adapters, which the scene names as it names the rest.
		...(part.mail
			? [
					"@mod/mail-smtp",
					"@mod/mfa-email",
					"@mod/mfa-email-proof",
					"@mod/mfa-email-wording",
					"@mod/mfa-email-proof-wording",
				]
			: []),
	],
	store: "volatile",
	config: {
		...(part.lockout
			? {
					"mfa-flows": {
						lockout: {
							threshold: part.lockout.threshold,
							backoff: `${part.lockout.backoffSeconds}s`,
							"max-backoff": `${part.lockout.maxBackoffSeconds ?? part.lockout.backoffSeconds}s`,
							budget: part.lockout.budget,
							"hard-limit": part.lockout.hardLimit,
						},
					},
				}
			: {}),
		mfa: { mode: part.mode },
		// As on legacy, no proof of the address is asked before a first binding.
		...(part.mail ? unasked : {}),
		// The scenes bind a code by mail as a factor that counts, which it is only where its proof adds `mfa`,
		// unless a scene keeps mfa-email's default, a way back.
		...(part.mail
			? { "mfa-email": { "adds-second-factor": part.mail.addsSecondFactor ?? true } }
			: {}),
		...(part.mail
			? {
					"mail-smtp": {
						host: part.mail.host,
						port: part.mail.port,
						security: "none",
						from: "conformance@issuer.example",
					},
				}
			: {}),
		seal: {
			current: { id: "conformance", key: part.sealKey ?? randomBytes(32).toString("base64") },
		},
	},
});

onNew(secondFactorArea, setUp);
