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
			"How many of one client's back-channel notices may wait to be tried again within `notify-within`, from 1 to 100000; past it, a notice the client fails is given up and logged with the client, leaving the queue to the others. Counted in a window of `notify-within`, or, where that is over a day, in each of its fewest equal parts of a day at most, each taking its part of this, rounded up; as a window starts at its first count, up to twice this may wait at once, or one notice more than the parts where that is more.",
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
	"logout-token-lifetime": setting
		.duration("s")
		.pipe(z.number().int().min(60).max(900))
		.prefault("5m")
		.describe(
			"How long a back-channel logout token lives, from 1m to 15m: each try makes its own, sent at once, so a notice tried again needs none longer.",
		),
	"hint-max-age": setting
		.duration("s")
		.pipe(z.number().int().min(60).max(86_400))
		.prefault("1d")
		.describe(
			"How long ago an `id_token_hint` may have been issued and still be taken, from 1m to 1d; an older one is refused, by GET or POST, as a logout another site may have started, so it never grows past a day.",
		),
	"frame-wait": setting
		.duration("ms")
		.pipe(z.number().int().min(2000).max(10_000))
		.prefault("2s")
		.describe(
			"How long the front-channel logout page lets the clients' frames load before it moves the browser on, from 2s to 10s: a longer one waits for slow pages, and keeps the person waiting as long; a shorter one would cut a slow client's logout off.",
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
