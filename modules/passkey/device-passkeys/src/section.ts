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
			"`gated`: exactly one contributed reading tells whether a subject holds a second factor that counts, as `device-passkeys-mfa` does beside `mfa`; boot is refused otherwise. `none`: the app keeps no second factors; boot is refused beside such a reading, and every start warns, as a subject holding one could then register and remove passkeys from a device.",
		),
	requests: z
		.number()
		.int()
		.min(1)
		.max(100_000)
		.prefault(30)
		.describe(
			"Requests allowed per source in each window, over the registration and removal routes together, from 1 to 100000.",
		),
	window: setting
		.duration("s")
		.pipe(z.number().int().min(1).max(86_400))
		.prefault("1m")
		.describe(
			"The window `requests` is counted over, from 1s to 1d in whole seconds, written with its unit, such as `1m`.",
		),
});

export type Settings = z.output<typeof section>;
