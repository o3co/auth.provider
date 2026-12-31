import { signerProofTypes } from "@mod/jwt-bearer";
import { defineModule } from "@mod/kernel";
import { passkeyEvidence } from "@mod/webauthn-login";
import { deviceProofType, secondFactorHolding } from "./contract.ts";
import { deviceEvidenceIn, evidenceTakes } from "./evidence/evidence.ts";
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
			if (readings.length > 1) {
				const by = readings.map(({ declaredBy }) => declaredBy).join(", ");
				return c.refuse(
					"device-passkeys",
					`more than one module tells who holds a second factor: ${by}`,
				);
			}
			if (!c.section["hwk-requires-user-verification"]) {
				c.log.warn("device-passkeys.user_verification_not_required", {
					reason: "hwk is added to a login whose passkey did not verify its user",
				});
			}
			return deviceEvidenceIn(c);
		}),
	],
);
