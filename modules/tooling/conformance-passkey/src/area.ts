import { area } from "@mod/conformance";

/** Passkeys registered from a session, and logging in with them, for one relying party. */
export interface PasskeyPart {
	/** The relying party's domain. */
	readonly rpId: string;
	/** The origins ceremonies may come from. */
	readonly origins: readonly string[];
	/** The pages that may frame a ceremony; none when left out. */
	readonly topOrigins?: readonly string[];
	/** Whether a ceremony needs a verified user; the target's default when left out. */
	readonly userVerification?: "required" | "preferred" | "discouraged";
	/** How long a challenge may be answered; the target's default when left out. */
	readonly challengeSeconds?: number;
	/** How many passkeys one user may hold; the target's default when left out. */
	readonly maxCredentials?: number;
	/** Logging in with a passkey at the token endpoint, and how many options requests a source may make. */
	readonly login?: {
		readonly requests: number;
		readonly windowSeconds: number;
		/** Whether the login reads `acr_values` and answers an acr of the code part's table. */
		readonly acrValues?: true;
	};
	/** Devices' keys, beside a passkey or to register one: the OAuth part's issuer whose signers they are, and its ledger's credential. */
	readonly device?: {
		readonly issuer: string;
		readonly credential?: string;
		/** What the app says of second factors, and whether `hwk` needs a verified user; the target's defaults when left out. */
		readonly secondFactors?: "gated" | "none";
		readonly verifiedUser?: boolean;
	};
	/** WebAuthn as a second factor, beside the second-factor area's, for the same relying party. */
	readonly secondFactor?: boolean;
	/** Logging in with a passkey into a browser session, and what it asks of password logins. */
	readonly session?: {
		/** Requests a source may make on each of its two routes, in `windowSeconds`. */
		readonly attempts?: number;
		readonly windowSeconds?: number;
		/** Whether a passkey login of a verified user proves a second factor; the target's default when left out. */
		readonly countsAsMfa?: boolean;
		/** Whether a password login of a subject holding a passkey is refused. */
		readonly password?: "allowed" | "refused-when-held";
		/** passkey-witness-http's section, pointing at a ledger the scene runs: the passkey witness, which refusing a password needs. */
		readonly witness?: Readonly<Record<string, unknown>>;
	};
}

export const passkeyArea = area<PasskeyPart>("passkey");
