import type { BuildContext } from "@mod/kernel";
import { type Passkeys, passkeys } from "@mod/passkeys";
import type { Device, DeviceProof } from "../proof/proof.ts";

/** Who asks for a passkey's assertion, and redeems it: this package, for the device. */
const requesterOf = ({ digest }: Device) => ({ by: "device-passkeys", id: digest });

/** The passkey a device's user uses beside a device proof: asked for, then judged. */
export function assertionsOver(passkeys: Passkeys) {
	return {
		/** The options a device's user uses a passkey by, with user verification. */
		askedOf: async (device: Device) =>
			(await passkeys.challenge(requesterOf(device), { userVerification: "required" })).options,
		/** The subject's own passkey, used for the device with its user verified, and when it was asked for; or why it is not. */
		judged: async (
			assertion: Readonly<Record<string, unknown>>,
			{ subject, device }: Extract<DeviceProof, { kind: "proved" }>,
		) => {
			const asserted = await passkeys.assert(assertion, requesterOf(device));
			if (asserted.kind === "refused") return { refused: "passkey_refused" };
			if (asserted.subject !== subject) return { refused: "another_subject" };
			if (!asserted.userVerified) return { refused: "user_not_verified" };
			return { since: asserted.challengedAt, credentialId: asserted.credentialId };
		},
	};
}

export type Assertions = ReturnType<typeof assertionsOver>;

/** What `assertionsIn` takes from the build context. */
export const assertionTakes = [passkeys] as const;

export const assertionsIn = async (c: BuildContext<unknown>) =>
	assertionsOver(await c.get(passkeys));
