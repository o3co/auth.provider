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
			"`gated`: one module tells whether a subject holds a second factor that counts, as `device-passkeys-mfa` does beside `mfa`, and boot is refused without it. `none`: the app keeps no second factors. Every start warns of it, since in an app that does keep them, every subject would be taken as holding none.",
		),
});

export type Settings = z.output<typeof section>;
