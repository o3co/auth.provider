import { setting } from "@mod/kernel";
import { z } from "zod";

export const section = z.strictObject({
	issuers: z
		.array(z.string().min(1))
		.min(1)
		.describe(
			"The issuers whose signers are devices, each one of `jwt-bearer.issuers` with linked subjects and keys contributed. The ledger answers `hardware` only for keys it checked, and never two devices' keys for one signer.",
		),
	"proof-lifetime": setting
		.duration("s")
		.pipe(z.number().int().min(10).max(300))
		.prefault("60s")
		.describe(
			"How long a device proof may live, from its `iat` to its `exp`, from `10s` to `5m` in whole seconds. An issuer's own `max-assertion-lifetime` narrows it.",
		),
	"hwk-requires-user-verification": z
		.boolean()
		.prefault(true)
		.describe(
			"Whether a login is device-bound, `hwk` in its amr, only where the passkey verified its user. With `false`, a passkey used without it counts too, which every start warns of.",
		),
	"second-factors": z
		.enum(["gated", "none"])
		.prefault("gated")
		.describe(
			"`gated`: exactly one contributed reading tells whether a subject holds a second factor that counts, as `device-passkeys-mfa` does beside `mfa`; boot is refused otherwise. `none`: the app keeps no second factors; boot is refused beside such a reading, and every start warns, as nothing then tells that a subject holds one.",
		),
});

export type Settings = z.output<typeof section>;
