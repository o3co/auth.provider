import { createHash } from "node:crypto";
import type { SignerProofs } from "@mod/jwt-bearer";
import type { Refusal } from "@mod/kernel";
import { deviceProofType } from "../contract.ts";
import type { Settings } from "../section.ts";

/** The longest proof read, in characters: one signed with ML-DSA-87 fits. */
const longest = 8192;

/** A device: one signer of one of the section's issuers. */
export interface Device {
	readonly entry: string;
	/** The one form it is kept and compared by, which holds no name of the signer. */
	readonly digest: string;
}

/** What a proof is asked to say, beside who signs it: its use, and the WebAuthn challenge beside it in canonical form. */
export type ProofAsk =
	| {
			readonly purpose: "login";
			readonly challenge: string;
			/** The client it must name. */
			readonly client: string;
			/** Which of the device's keys may verify it, by thumbprint. */
			readonly holds: (thumbprint: string) => boolean;
	  }
	/** With no challenge beside it, it must name none. */
	| { readonly purpose: "registration-options"; readonly challenge: string | undefined }
	| { readonly purpose: "registration" | "removal"; readonly challenge: string };

export type DeviceProof =
	| {
			readonly kind: "proved";
			readonly device: Device;
			/** The subject linked to the device. */
			readonly subject: string;
			/** Whether the ledger says the device's keys are in hardware. */
			readonly hardware: boolean;
	  }
	| { readonly kind: "refused"; readonly reason: "malformed" | "untrusted_device" | "another_use" };

/** Checks a device proof as sent. Throws Unavailable when it cannot tell. */
export type ProveDevice = (proof: unknown, ask: ProofAsk) => Promise<DeviceProof>;

const refused = (reason: Extract<DeviceProof, { kind: "refused" }>["reason"]): DeviceProof => ({
	kind: "refused",
	reason,
});

const deviceOf = (entry: string, signer: string): Device => ({
	entry,
	digest: createHash("sha256")
		.update(JSON.stringify([entry, signer]))
		.digest("base64url"),
});

export function provingWith(
	proofs: Pick<SignerProofs, "verify">,
	{ issuers, "proof-lifetime": seconds }: Pick<Settings, "issuers" | "proof-lifetime">,
): ProveDevice {
	return async (proof, ask) => {
		if (typeof proof !== "string" || proof.length > longest) return refused("malformed");
		const proved = await proofs.verify(proof, {
			typ: deviceProofType,
			entries: issuers,
			maxLifetimeMs: seconds * 1000,
			...(ask.purpose === "login" ? { holds: ask.holds } : {}),
		});
		if (proved.kind === "invalid") return refused("untrusted_device");
		const { entry, signer, subject, hardware, claims } = proved;
		const meant =
			claims.purpose === ask.purpose &&
			claims.challenge === ask.challenge &&
			(ask.purpose !== "login" || claims.client_id === ask.client);
		if (!meant) return refused("another_use");
		return { kind: "proved", device: deviceOf(entry, signer), subject, hardware };
	};
}

/** The refusals of boot for the section's issuers whose signers cannot prove, each at its place. */
export const provingRefusals = (
	proofs: Pick<SignerProofs, "proving">,
	issuers: Settings["issuers"],
): readonly Refusal[] =>
	issuers.flatMap((entry, at) => {
		const told = proofs.proving(entry);
		return told.kind === "proving"
			? []
			: [{ where: `device-passkeys.issuers.${at}`, reason: told.reason }];
	});
