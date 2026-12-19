import { setting } from "@mod/kernel";
import { urlSetting } from "@mod/url-setting";
import { z } from "zod";

export const section = z.strictObject({
	"remember-for": setting
		.duration("s")
		.pipe(z.number().int().min(60).max(2_592_000))
		.prefault("1d")
		.describe(
			"How long a session's clients are kept from a redemption, from 1m to 30d; at least as long as a session lives.",
		),
	"notify-within": setting
		.duration("s")
		.pipe(z.number().int().min(60).max(604_800))
		.prefault("1d")
		.describe("How long an undelivered back-channel notice is tried again, from 1m to 7d."),
	"notices-per-client": z
		.number()
		.int()
		.min(1)
		.max(100_000)
		.prefault(1000)
		.describe(
			"How many of one client's back-channel notices may wait to be tried again within `notify-within`; past it, a notice the client fails is given up and logged with the client, leaving the queue to the others.",
		),
	"sweep-interval": setting
		.duration("s")
		.pipe(z.number().int().min(1).max(3600))
		.prefault("1m")
		.describe("How often each host sweeps the kept notices, from 1s to 1h."),
	"confirm-within": setting
		.duration("s")
		.pipe(z.number().int().min(60).max(900))
		.prefault("5m")
		.describe(
			"How long a logout that asks the person waits for them, from 1m to 15m: the request the logout carries to the confirmation, and the confirmation page.",
		),
	"error-page": urlSetting({ schemes: ["https"], loopbackHttp: true })
		.optional()
		.describe(
			"Where a browser's refused logout request is sent, with `error` and `error_description` in its query: an https URL (http only on a loopback host, with `kernel.environment = development`). Without it, every refusal is answered as JSON.",
		),
	requests: z
		.number()
		.int()
		.min(1)
		.max(100_000)
		.prefault(60)
		.describe(
			"Logout requests allowed per source in each window, a GET and a POST together, before any hint is checked.",
		),
	window: setting
		.duration("s")
		.pipe(z.number().int().min(1).max(86_400))
		.prefault("1m")
		.describe("The window `requests` is counted over, from `1s` to `1d` in whole seconds."),
});

export type Settings = z.output<typeof section>;
