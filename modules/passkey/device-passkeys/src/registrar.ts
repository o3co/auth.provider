import type { Registrar } from "@mod/passkeys";
import type { Device } from "./proof/proof.ts";

const by = "device-passkeys";

/** Through whom a passkey registered on a device is kept: this module, and the device. */
export const registrarOf = ({ digest }: Device): Registrar => ({ by, id: digest });

/** Whether a passkey was registered on a device. */
export function registeredOn(registrar: Registrar | undefined, device: Device): boolean {
	const own = registrarOf(device);
	return registrar?.by === own.by && registrar.id === own.id;
}
