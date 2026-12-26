import { Unavailable } from "@mod/kernel";
import { type RateLimit, windowCeilingMs } from "@mod/rate-limit";
import { expect, it } from "vitest";
import { shareWith } from "../share.ts";

const day = 86_400_000;

/**
 * A count per name and client in a window, as `rate-limit` keeps it, with the hits it was asked; a
 * window past `rate-limit`'s ceiling is refused with a TypeError, as `rate-limit` refuses it.
 */
function sharesOf() {
	const counts = new Map<string, number>();
	const asked: { name: string; key: string; limit: number; ms: number }[] = [];
	const shares: Pick<RateLimit, "hit"> = {
		hit: async (name, key, window) => {
			if (!(window.ms <= windowCeilingMs)) throw new TypeError("rate-limit: a window too long");
			asked.push({ name, key, ...window });
			const id = `${name}\n${key}`;
			const n = counts.get(id) ?? 0;
			if (n >= window.limit) return { kind: "limited", retryAfterMs: window.ms };
			counts.set(id, n + 1);
			return { kind: "allowed" };
		},
	};
	return { shares, asked };
}

it("answers within while a client's notices counted are within its share, each client counted on its own", async () => {
	const count = shareWith(sharesOf().shares, day, 2);
	const counts = [await count("app"), await count("other"), await count("app")];
	expect(counts).toEqual(["within", "within", "within"]);
});

it("answers over for a notice counted once the client's share is full", async () => {
	const count = shareWith(sharesOf().shares, day, 1);
	expect([await count("app"), await count("app"), await count("other")]).toEqual([
		"within",
		"over",
		"within",
	]);
});

it("counts the share in a window of notify-within, or, where that is over a day, in each of its fewest equal parts within a day, taking its part of the share, rounded up", async () => {
	for (const [within, share, name, limit, ms] of [
		[3_600_000, 1000, "rp-logout.waiting", 1000, 3_600_000],
		[day, 1000, "rp-logout.waiting", 1000, day],
		[2 * day, 1000, "rp-logout.waiting-part", 500, day],
		[30 * 3_600_000, 1000, "rp-logout.waiting-part", 500, 15 * 3_600_000],
		[2 * day + 1000, 7, "rp-logout.waiting-part", 3, 57_600_334],
		[7 * day, 1000, "rp-logout.waiting-part", 143, day],
		[7 * day, 1, "rp-logout.waiting-part", 1, day],
	] as const) {
		const counted = sharesOf();
		await shareWith(counted.shares, within, share)("app");
		expect(counted.asked).toEqual([{ name, key: "app", limit, ms }]);
	}
});

it("answers within at most the larger of twice the share and one more than its parts, in any span of notify-within", async () => {
	// Fixed windows, each from its first count and never extended: notify-within meets at most one
	// more of them than fit in it.
	for (let within = 60_000; within <= 7 * day; within += 3_607_000) {
		for (const share of [1, 2, 3, 4, 5, 7, 8, 999, 1000, 100_000]) {
			const counted = sharesOf();
			await shareWith(counted.shares, within, share)("app");
			const [window] = counted.asked;
			if (!window) throw new Error("not counted");
			const met = Math.ceil(within / window.ms) + 1;
			expect(window.ms).toBeLessThanOrEqual(windowCeilingMs);
			expect(met * window.limit).toBeLessThanOrEqual(Math.max(2 * share, met));
		}
	}
});

it("answers uncounted where rate-limit is unavailable, and throws anything else it throws", async () => {
	const failing = (why: Error): Pick<RateLimit, "hit"> => ({
		hit: async () => {
			throw why;
		},
	});
	expect(await shareWith(failing(new Unavailable("rate-limit")), day, 1)("app")).toBe("uncounted");
	const refused = new TypeError("rate-limit: a window too long");
	await expect(shareWith(failing(refused), day, 1)("app")).rejects.toBe(refused);
});
