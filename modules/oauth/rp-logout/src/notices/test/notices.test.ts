import type { Client } from "@mod/clients";
import { Unavailable } from "@mod/kernel";
import { recordingLog } from "@mod/kernel/testing";
import { OutboundUnavailable } from "@mod/outbound";
import type { RateLimit } from "@mod/rate-limit";
import { expect, it } from "vitest";
import type { PendingNotices } from "../../store.ts";
import { type NoticeParts, noticesOver } from "../notices.ts";

const retryMs = 60_000;
const notifyMs = 86_400_000;
const uri = "https://app.example/bc";
const unavailable = async () => 503;
const noAnswer = async (): Promise<number> => {
	throw new OutboundUnavailable("timeout");
};

/**
 * The notices over a clock the test moves, a store kept in memory holding one notice made now, and a
 * client answering in turn, then with 200. The store holds a notice once, as every store does, and
 * goes through what it holds as it is then, so a sweep comes upon a notice kept again while it runs,
 * as one that reads another shard later does.
 */
function noticesFor(
	answers: (() => Promise<number>)[] = [],
	more: Partial<Pick<NoticeParts, "shares" | "share" | "clients" | "keys">> = {},
) {
	let now = 1_800_000_000_000;
	/** Whether the store refuses to keep a notice, as a full shard does. */
	let full = false;
	const made = now;
	const notice = JSON.stringify({
		client: "app",
		session: "s-1",
		subject: "alice",
		until: made + notifyMs,
		jti: "j-1",
		added: "x",
	});
	const kept = new Set<string>([notice]);
	const pending: PendingNotices = {
		add: async (added) => {
			if (full) throw new Unavailable("rp-logout-store");
			kept.add(added);
		},
		done: async (settled) => {
			kept.delete(settled);
		},
		each: async (handle) => {
			let failed = 0;
			for (const listed of kept) await handle(listed).catch(() => failed++);
			return { failed };
		},
	};
	const sent: string[] = [];
	const logged = recordingLog();
	const client: Client = {
		id: "app",
		kind: "confidential",
		method: "client_secret_basic",
		registered: true,
		section: <T>() =>
			({ "backchannel-logout-uri": uri, "backchannel-logout-session-required": true }) as T,
	};
	const notices = noticesOver({
		keys: { sign: async () => "token" },
		outbound: {
			fetch: async (url) => {
				sent.push(url);
				const status = await (answers.shift() ?? (async () => 200))();
				return { status, headers: new Map(), body: new Uint8Array() };
			},
		},
		clients: { find: async () => client },
		issuer: "https://as.example",
		pending,
		sessionClients: { members: async () => [] },
		clock: { now: () => now },
		random: { bytes: (length) => new Uint8Array(length) },
		log: logged.log,
		notifyMs,
		retryMs,
		shares: sharesOf().shares,
		share: 1000,
		...more,
	});
	return {
		notices,
		notice,
		pending,
		logged: () => logged.lines(),
		made,
		answers,
		sent,
		kept: () => [...kept].map((k) => JSON.parse(k) as Record<string, unknown>),
		now: () => now,
		advance: (ms: number) => {
			now += ms;
		},
		fill: (to: boolean) => {
			full = to;
		},
	};
}

/** A count per client in a window as `rate-limit` keeps it, with the hits it was asked. */
function sharesOf() {
	const counts = new Map<string, number>();
	const asked: { name: string; key: string; limit: number; ms: number }[] = [];
	const shares: Pick<RateLimit, "hit"> = {
		hit: async (name, key, window) => {
			asked.push({ name, key, ...window });
			const n = counts.get(key) ?? 0;
			if (n >= window.limit) return { kind: "limited", retryAfterMs: window.ms };
			counts.set(key, n + 1);
			return { kind: "allowed" };
		},
	};
	return { shares, asked };
}

/** A notice for `client` made now, another than the one `noticesFor` keeps. */
const another = (made: number, jti: string, client = "app") =>
	JSON.stringify({ client, session: `s-${jti}`, subject: "alice", until: made + notifyMs, jti });

it("waits a sweep's interval after a failed try before sending a notice again, whether the client answers it is unavailable or no answer comes [oidc-bcl-2.5-a]", async () => {
	for (const failing of [unavailable, noAnswer]) {
		const t = noticesFor([failing]);
		await t.notices.deliver([t.notice]);
		expect(t.sent).toEqual([uri]);
		// Kept with the time before which it is not tried, its other fields, those it does not know among them, as they were.
		expect(t.kept()).toEqual([{ ...JSON.parse(t.notice), after: t.made + retryMs }]);
		await t.notices.sweep();
		t.advance(retryMs - 1);
		await t.notices.sweep();
		expect(t.sent).toEqual([uri]);
		t.advance(1);
		await t.notices.sweep();
		expect([t.sent, t.kept()]).toEqual([[uri, uri], []]);
	}
});

it("waits again after each failed try, a sweep's interval after it was last due", async () => {
	const t = noticesFor([unavailable, async () => 429]);
	await t.notices.deliver([t.notice]);
	t.advance(retryMs);
	await t.notices.sweep();
	expect(t.sent).toHaveLength(2);
	expect(t.kept().map((k) => k.after)).toEqual([t.made + 2 * retryMs]);
	t.advance(retryMs - 1);
	await t.notices.sweep();
	expect(t.sent).toHaveLength(2);
	t.advance(1);
	await t.notices.sweep();
	expect([t.sent.length, t.kept()]).toEqual([3, []]);
});

it("keeps one notice where two hosts fail it at once, their clocks apart [oidc-bcl-2.5-a]", async () => {
	const t = noticesFor();
	// Each try fails a few milliseconds after the other, as on two hosts.
	const later = async () => {
		t.advance(7);
		return 503;
	};
	t.answers.push(later, later);
	await Promise.all([t.notices.sweep(), t.notices.sweep()]);
	expect(t.sent).toEqual([uri, uri]);
	expect(t.kept()).toEqual([{ ...JSON.parse(t.notice), after: t.made + retryMs }]);
});

it("tries at once a notice kept before notices waited, and one a late sweep finds past its time, once a sweep until it is due later", async () => {
	const t = noticesFor([unavailable, unavailable]);
	// A notice without a time to wait for, kept by an earlier host, is found by a sweep ten intervals late.
	t.advance(10 * retryMs);
	await t.notices.sweep();
	// The notice kept again is still past its time, and the sweep comes upon it: passed over until the next.
	expect(t.sent).toHaveLength(1);
	// Due a sweep's interval after it was made: already past, so the next sweep tries it.
	expect(t.kept().map((k) => k.after)).toEqual([t.made + retryMs]);
	await t.notices.sweep();
	expect(t.sent).toHaveLength(2);
	expect(t.kept().map((k) => k.after)).toEqual([t.made + 2 * retryMs]);
	await t.notices.sweep();
	expect([t.sent.length, t.kept()]).toEqual([3, []]);
});

it("keeps a notice its client fails to wait only within the client's share, and gives up one past it, logged with the client", async () => {
	const counted = sharesOf();
	const t = noticesFor([unavailable, unavailable, unavailable], {
		shares: counted.shares,
		share: 2,
	});
	const [second, third] = [another(t.made, "j-2"), another(t.made, "j-3")];
	await t.pending.add(second);
	await t.pending.add(third);
	await t.notices.deliver([t.notice, second, third]);
	expect(t.sent).toHaveLength(3);
	expect(t.kept().map((k) => [k.jti, k.after])).toEqual([
		["j-1", t.made + retryMs],
		["j-2", t.made + retryMs],
	]);
	expect(t.logged().filter((l) => l.event === "rp-logout.notice_over_share")).toEqual([
		{ level: "warn", event: "rp-logout.notice_over_share", fields: { client: "app" } },
	]);
	// Counted by client in a window of notify-within.
	expect(counted.asked.map((a) => [a.name, a.key, a.limit, a.ms])).toEqual(
		Array(3).fill(["rp-logout.waiting", "app", 2, notifyMs]),
	);
});

it("counts a notice once, at its first failure, and nothing a client takes at once", async () => {
	const counted = sharesOf();
	const t = noticesFor([async () => 200, unavailable, unavailable, unavailable], {
		shares: counted.shares,
		share: 1,
	});
	const taken = another(t.made, "j-0");
	await t.pending.add(taken);
	await t.notices.deliver([taken, t.notice]);
	expect(counted.asked).toHaveLength(1);
	for (const _ of [1, 2]) {
		t.advance(retryMs);
		await t.notices.sweep();
	}
	expect([t.sent.length, counted.asked.length]).toEqual([4, 1]);
	expect(t.kept().map((k) => k.jti)).toEqual(["j-1"]);
});

it("another client's share is its own", async () => {
	const t = noticesFor([unavailable, unavailable], { share: 1 });
	const other = another(t.made, "j-2", "other");
	await t.pending.add(other);
	await t.notices.deliver([t.notice, other]);
	expect(t.kept().map((k) => k.client)).toEqual(["app", "other"]);
});

it("keeps a failed notice to wait, uncounted, where its share cannot be counted", async () => {
	const down: Pick<RateLimit, "hit"> = {
		hit: async () => {
			throw new Unavailable("rate-limit");
		},
	};
	const t = noticesFor([unavailable, async () => 200], { shares: down });
	await t.notices.deliver([t.notice]);
	expect(t.kept()).toEqual([{ ...JSON.parse(t.notice), after: t.made + retryMs }]);
	t.advance(retryMs);
	await t.notices.sweep();
	expect([t.sent.length, t.kept()]).toEqual([2, []]);
});

it("counts only the client's own failures: its asking again, or no answer from it but for outbound's own load", async () => {
	const failing =
		(failure: "timeout" | "unreachable" | "proxy-refused") => async (): Promise<number> => {
			throw new OutboundUnavailable(failure);
		};
	for (const own of [
		unavailable,
		async () => 429,
		failing("timeout"),
		failing("unreachable"),
		failing("proxy-refused"),
	]) {
		const counted = sharesOf();
		const t = noticesFor([own], { shares: counted.shares });
		await t.notices.deliver([t.notice]);
		expect([counted.asked.length, t.kept().map((k) => k.after)]).toEqual([1, [t.made + retryMs]]);
	}
});

it("leaves a notice as it was, uncounted, where the try fails on this side, tried again at the next sweep", async () => {
	const down = async (): Promise<never> => {
		throw new Unavailable("down");
	};
	const busy = async (): Promise<number> => {
		throw new OutboundUnavailable("busy");
	};
	for (const [answers, more] of [
		[[], { clients: { find: down } }],
		[[], { keys: { sign: down } }],
		[[busy], {}],
	] as const) {
		const counted = sharesOf();
		const t = noticesFor([...answers], { shares: counted.shares, ...more });
		await t.notices.deliver([t.notice]);
		expect([counted.asked, t.kept()]).toEqual([[], [JSON.parse(t.notice)]]);
	}
	// Tried again at the next sweep, with no wait: outbound free again, it goes.
	const t = noticesFor([busy]);
	await t.notices.deliver([t.notice]);
	await t.notices.sweep();
	expect([t.sent.length, t.kept()]).toEqual([2, []]);
});

it("counts a notice once its wait is kept: where the store cannot keep it, neither is it counted", async () => {
	const counted = sharesOf();
	const t = noticesFor([unavailable, unavailable, unavailable, unavailable], {
		shares: counted.shares,
	});
	t.fill(true);
	await t.notices.deliver([t.notice]);
	await t.notices.sweep();
	expect([counted.asked.length, t.kept()]).toEqual([0, [JSON.parse(t.notice)]]);
	t.fill(false);
	await t.notices.sweep();
	expect(counted.asked).toHaveLength(1);
	t.advance(retryMs);
	await t.notices.sweep();
	expect([t.sent.length, counted.asked.length]).toEqual([4, 1]);
});
