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

/** Readings counted by device-passkeys: one, or none where its section says the app keeps no second factors. */
export const secondFactorHolding = extensionPoint<SecondFactorHolding>(
	"device-passkeys.second-factor-holding",
	{ multiplicity: "many" },
);
