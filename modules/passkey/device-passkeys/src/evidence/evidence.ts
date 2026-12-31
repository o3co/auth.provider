import { type Audit, audit, declaredAudit } from "@mod/audit";
import { signerProofs } from "@mod/jwt-bearer";
import type { BuildContext, Refusal } from "@mod/kernel";
import { type SenderBindings, senderBinding } from "@mod/sender-binding";
import type { EvidenceVerdict, PasskeyEvidence } from "@mod/webauthn-login";
import events from "../audit-events.ts";
import {
	type DeviceProof,
	type ProveDevice,
	provingRefusals,
	provingWith,
} from "../proof/proof.ts";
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

/** What the evidence is judged with. */
export interface EvidenceParts {
	readonly prove: ProveDevice;
	readonly provesKey: SenderBindings["provesKey"];
	readonly audit: Pick<Audit, "record">;
	/** Whether only a passkey used with user verification is device-bound. */
	readonly verification: boolean;
}

export function deviceEvidenceWith(p: EvidenceParts): PasskeyEvidence {
	const { record } = declaredAudit(p.audit, events);
	return {
		member: "device_proof",
		adds: [hardwareKey],
		judge: async (proof, asserted, { client, binding }): Promise<EvidenceVerdict> => {
			const refused = (reason: string): EvidenceVerdict => {
				record("device_passkey.login.refused", { attributes: { client: client.id, reason } });
				return { kind: "refused" };
			};
			// A binding of a kind that proves no key, such as a certificate's, is none here either.
			if (binding === undefined || !p.provesKey(binding, binding.confirmation)) {
				return refused("unbound");
			}
			const proved = await p.prove(proof, {
				purpose: "login",
				challenge: asserted.challenge,
				client: client.id,
				holds: (thumbprint) => p.provesKey(binding, thumbprint),
			});
			if (proved.kind === "refused") return refused(proved.reason);
			if (proved.subject !== asserted.subject) return refused("another_subject");
			const result = resultOf(proved, asserted, p.verification);
			record("device_passkey.login", {
				subject: asserted.subject,
				attributes: { client: client.id, entry: proved.device.entry, result },
			});
			return result === "bound" ? { kind: "adds", amr: [hardwareKey] } : { kind: "none" };
		},
	};
}

/** What `deviceEvidenceIn` takes from the build context. */
export const evidenceTakes = [audit, senderBinding, signerProofs] as const;

/** The evidence over the assembly's contracts, or every reason it cannot be judged. */
export const deviceEvidenceIn = async (
	c: BuildContext<Settings>,
): Promise<
	| { readonly kind: "evidence"; readonly evidence: PasskeyEvidence }
	| { readonly kind: "refused"; readonly refusals: readonly Refusal[] }
> => {
	const bindings = await c.get(senderBinding);
	const proofs = await c.get(signerProofs);
	const refusals = [...provingRefusals(proofs, c.section.issuers)];
	if (!bindings.provesKeys()) {
		refusals.push({
			where: "device-passkeys",
			reason: "a device proof needs a sender binding that proves a key: compose dpop",
		});
	}
	if (refusals.length > 0) return { kind: "refused", refusals };
	const evidence = deviceEvidenceWith({
		prove: provingWith(proofs, c.section),
		provesKey: (binding, thumbprint) => bindings.provesKey(binding, thumbprint),
		audit: await c.get(audit),
		verification: c.section["hwk-requires-user-verification"],
	});
	return { kind: "evidence", evidence };
};
