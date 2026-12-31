import { extensionPoint } from "@mod/kernel";

/** The type of the JWT a device signs beside a passkey: a device proof. */
export const deviceProofType = "device-passkey+jwt";

/** Whether subjects hold a second factor that counts, as the module that keeps second factors tells it. */
export interface SecondFactorHolding {
	/** The contributing module's name, told where boot is refused. */
	readonly declaredBy: string;
	/** Throws Unavailable when it cannot tell. */
	held(subject: string): Promise<boolean>;
}

/** Counted by device-passkeys: one at most, so that no other reading stands in for it. */
export const secondFactorHolding = extensionPoint<SecondFactorHolding>(
	"device-passkeys.second-factor-holding",
	{ multiplicity: "many" },
);
