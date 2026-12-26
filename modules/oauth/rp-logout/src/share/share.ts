import { type BuildContext, isUnavailable } from "@mod/kernel";
import { type RateLimit, rateLimit, windowCeilingMs } from "@mod/rate-limit";
import type { Settings } from "../section.ts";

/** What a count answers: the notice counted now is over its client's share, within it, or not counted. */
export type ShareCount = "over" | "within" | "uncounted";

/** A count of one notice of a client against the client's share. */
export type Share = (client: string) => Promise<ShareCount>;

/**
 * A client's share of the notices kept waiting, counted through `shares` in a window of `notifyMs`,
 * or in each of its fewest equal parts within `windowCeilingMs`, as `share`'s card says.
 */
export function shareWith(shares: Pick<RateLimit, "hit">, notifyMs: number, share: number): Share {
	const parts = Math.ceil(notifyMs / windowCeilingMs);
	const name = parts === 1 ? "rp-logout.waiting" : "rp-logout.waiting-part";
	const window = { limit: Math.ceil(share / parts), ms: Math.ceil(notifyMs / parts) };
	return async (client) => {
		const hit = await shares.hit(name, client, window).catch((why) => {
			if (isUnavailable(why)) return undefined;
			throw why;
		});
		if (hit === undefined) return "uncounted";
		return hit.kind === "limited" ? "over" : "within";
	};
}

/** What `shareFrom` takes from the composition. */
export const shareTakes = [rateLimit] as const;

/** The share, from the composition's `rate-limit` and the section's `notify-within` and `notices-per-client`. */
export async function shareFrom(c: BuildContext<Settings>): Promise<Share> {
	return shareWith(
		await c.get(rateLimit),
		c.section["notify-within"] * 1000,
		c.section["notices-per-client"],
	);
}
