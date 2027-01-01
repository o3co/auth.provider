import { signerProofTypes } from "@mod/jwt-bearer";
import { defineModule } from "@mod/kernel";
import { passkeyEvidence } from "@mod/webauthn-login";
import { deviceProofType, secondFactorHolding } from "./contract.ts";
import { deviceEvidenceIn, evidenceTakes } from "./evidence/evidence.ts";
import { secondFactorRefusals } from "./second-factors.ts";
import { section } from "./section.ts";

export default defineModule(
	{
		name: "device-passkeys",
		section,
		replicaSafe: true,
		takes: [secondFactorHolding, ...evidenceTakes],
	},
	(m) => [
		m.contribute(signerProofTypes).by(() => ({ typ: deviceProofType })),
		m.contribute(passkeyEvidence).by(async (c) => {
			const readings = await c.collect(secondFactorHolding);
			const judged = await deviceEvidenceIn(c);
			const stated = c.section["second-factors"];
			const refusals = [
				...(judged.kind === "refused" ? judged.refusals : []),
				...secondFactorRefusals(readings, stated),
			];
			if (judged.kind === "refused" || refusals.length > 0) return c.refuseAll(refusals);
			if (!c.section["hwk-requires-user-verification"]) {
				c.log.warn("device-passkeys.user_verification_not_required", {
					reason: "hwk is added to a login whose passkey did not verify its user",
				});
			}
			if (stated === "none") {
				c.log.warn("device-passkeys.second_factors_unread", {
					reason: "nothing composed tells whether a subject holds a second factor",
				});
			}
			return judged.evidence;
		}),
	],
);
