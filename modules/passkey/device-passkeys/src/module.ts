import { routes } from "@mod/http";
import { signerProofs, signerProofTypes } from "@mod/jwt-bearer";
import { contract, defineModule } from "@mod/kernel";
import { passkeyEvidence } from "@mod/webauthn-login";
import { assertionsIn, assertionTakes } from "./assertion/assertion.ts";
import { deviceProofType, type SecondFactorHolding, secondFactorHolding } from "./contract.ts";
import { deviceEvidenceIn, evidenceTakes } from "./evidence/evidence.ts";
import { exchangeIn, exchangeTakes } from "./exchange/exchange.ts";
import { provingWith } from "./proof/proof.ts";
import { registrationIn, registrationTakes } from "./registration/registration.ts";
import { removalIn, removalTakes } from "./removal/removal.ts";
import { secondFactorRefusals } from "./second-factors.ts";
import { section } from "./section.ts";

/** Who tells whether a subject holds a second factor, as the section says: one reading, or none where the app keeps none. */
const secondFactors = contract<Partial<Pick<SecondFactorHolding, "held">>>(
	"device-passkeys.second-factors",
);

export default defineModule(
	{
		name: "device-passkeys",
		section,
		replicaSafe: true,
		takes: [
			secondFactorHolding,
			...evidenceTakes,
			...exchangeTakes,
			...assertionTakes,
			...registrationTakes,
			...removalTakes,
		],
	},
	(m) => [
		m.contribute(signerProofTypes).by(() => ({ typ: deviceProofType })),
		m.contribute(passkeyEvidence).by(async (c) => {
			const judged = await deviceEvidenceIn(c);
			if (judged.kind === "refused") return c.refuseAll(judged.refusals);
			if (!c.section["hwk-requires-user-verification"]) {
				c.log.warn("device-passkeys.user_verification_not_required", {
					reason: "hwk is added to a login whose passkey did not verify its user",
				});
			}
			return judged.evidence;
		}),
		m.provide(secondFactors).by(async (c) => {
			const readings = await c.collect(secondFactorHolding);
			const stated = c.section["second-factors"];
			const refusals = secondFactorRefusals(readings, stated);
			if (refusals.length > 0) return c.refuseAll(refusals);
			if (stated === "none") {
				c.log.warn("device-passkeys.second_factors_unread", {
					reason: "nothing composed tells whether a subject holds a second factor",
				});
			}
			const [reading] = readings;
			return reading ? { held: (subject) => reading.held(subject) } : {};
		}),
		...(["options", "verify"] as const).map((name) =>
			m.contribute(routes).by(async (c) => {
				const prove = provingWith(await c.get(signerProofs), c.section);
				const { held } = await c.get(secondFactors);
				return (await registrationIn(c, prove, await exchangeIn(c, held), await assertionsIn(c)))[
					name
				];
			}),
		),
		m.contribute(routes).by(async (c) => {
			const prove = provingWith(await c.get(signerProofs), c.section);
			const { held } = await c.get(secondFactors);
			return removalIn(c, prove, await exchangeIn(c, held), await assertionsIn(c));
		}),
	],
);
