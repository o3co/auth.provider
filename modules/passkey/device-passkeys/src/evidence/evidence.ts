import { audit, declaredAudit } from "@mod/audit";
import type { BuildContext } from "@mod/kernel";
import { senderBinding } from "@mod/sender-binding";
import type { EvidenceVerdict, PasskeyEvidence } from "@mod/webauthn-login";
import events from "../audit-events.ts";
import { type DeviceProof, type ProveDevice, provingIn, provingTakes } from "../proof/proof.ts";
import { registeredOn } from "../registrar.ts";
import type { Settings } from "../section.ts";

/** What a device-bound login's amr adds: a key held in hardware (RFC 8176). */
const hardwareKey = "hwk";

type Proved = Extract<DeviceProof, { kind: "proved" }>;
type Asserted = Parameters<PasskeyEvidence["judge"]>[1];

/** Why a login whose proof holds is not device-bound, or that it is. */
function resultOf(proved: Proved, asserted: Asserted, verification: boolean) {
	if (!registeredOn(asserted.registrar, proved.device)) return "not_bound";
	if (!proved.hardware) return "not_hardware";
	if (verification && !asserted.userVerified) return "not_verified";
	return "bound";
}

/** What `deviceEvidenceIn` takes from the build context. */
export const evidenceTakes = [audit, senderBinding, ...provingTakes] as const;

/** The evidence over the assembly's contracts; refuses boot where no binding proves a key. */
export const deviceEvidenceIn = async (c: BuildContext<Settings>): Promise<PasskeyEvidence> => {
	const bindings = await c.get(senderBinding);
	const prove: ProveDevice = await provingIn(c);
	if (!bindings.provesKeys()) {
		return c.refuse(
			"device-passkeys",
			"a device proof needs a sender binding that proves a key: compose dpop",
		);
	}
	const verification = c.section["hwk-requires-user-verification"];
	const record = declaredAudit(await c.get(audit), events).record;
	return {
		member: "device_proof",
		adds: [hardwareKey],
		judge: async (proof, asserted, { client, binding }): Promise<EvidenceVerdict> => {
			const refused = (reason: string): EvidenceVerdict => {
				record("device_passkey.login.refused", { attributes: { client: client.id, reason } });
				return { kind: "refused" };
			};
			if (binding === undefined) return refused("unbound");
			const proved = await prove(proof, {
				purpose: "login",
				challenge: asserted.challenge,
				client: client.id,
				holds: (thumbprint) => bindings.provesKey(binding, thumbprint),
			});
			if (proved.kind === "refused") return refused(proved.reason);
			if (proved.subject !== asserted.subject) return refused("another_subject");
			const result = resultOf(proved, asserted, verification);
			record("device_passkey.login", {
				subject: asserted.subject,
				attributes: { client: client.id, entry: proved.device.entry, result },
			});
			return result === "bound" ? { kind: "adds", amr: [hardwareKey] } : { kind: "none" };
		},
	};
};
