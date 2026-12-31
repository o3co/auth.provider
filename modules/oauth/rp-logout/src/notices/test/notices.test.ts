import type { Client } from "@mod/clients";
import { Unavailable } from "@mod/kernel";
import { recordingLog } from "@mod/kernel/testing";
import { type OutboundFailure, OutboundUnavailable } from "@mod/outbound";
import { memoryRecords } from "@mod/records/testing";
import { expect, it } from "vitest";
import { bodyOf, entryOf, idOf, keep, move, type Notice } from "../../notice-body/notice-body.ts";
import type { Share } from "../../share/share.ts";
import type { NoticeBodies, NoticeQueue, PendingNotices } from "../../store.ts";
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
	more: Partial<Pick<NoticeParts, "share" | "clients" | "keys" | "idTokenAlgOf" | "notifyMs">> = {},
) {
	let now = 1_800_000_000_000;
	/** Whether the queue refuses to keep an entry, as a full shard does. */
	let full = false;
	/** Whether the queue cannot say an entry done. */
	let stuck = false;
	/** Whether the bodies cannot remove one. */
	let held = false;
	const made = now;
	const within = more.notifyMs ?? notifyMs;
	const notice = JSON.stringify({
		client: "app",
		session: "s-1",
		subject: "alice",
		until: made + within,
		jti: "j-1",
		added: "x",
	});
	const kept = new Set<string>([notice]);
	const pending: PendingNotices = {
		add: async (added) => {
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
	const log = recordingLog();
	// The bodies and their queue in memory.
	const stand = memoryRecords<string>(() => now, { shards: 1, perShard: 100 });
	const queue: NoticeQueue = {
		add: async (entry) => {
			if (full) throw new Unavailable("rp-logout-store");
			await stand.deferred.add(entry);
		},
		done: async (entry) => {
			if (stuck) throw new Unavailable("rp-logout-store");
			await stand.deferred.done(entry);
		},
		each: stand.deferred.each,
	};
	/** Subjects erased: no body is created for them. */
	const erased = new Set<string>();
	const bodies: NoticeBodies = {
		create: async (id, body, ms, subject) =>
			erased.has(subject) ? "erased" : stand.records.create(id, body, ms),
		read: stand.records.read,
		remove: async (id) => {
			if (held) throw new Unavailable("rp-logout-store");
			return stand.records.remove(id);
		},
	};
	const sent: string[] = [];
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
		idTokenAlgOf: () => "RS256",
		issuer: "https://as.example",
		pending,
		bodies,
		queue,
		sessionClients: { members: async () => [] },
		clock: { now: () => now },
		random: { bytes: (length) => new Uint8Array(length) },
		log: log.log,
		notifyMs,
		tokenSeconds: 300,
		retryMs,
		share: countOf().count,
		...more,
	});
	const entries = async () => {
		const found: string[] = [];
		await stand.deferred.each(async (x) => void found.push(x));
		return found;
	};
	/** What the 0.19 notice tells, as a body holds it. */
	const { added: _, ...told } = JSON.parse(notice) as Record<string, unknown>;
	/** The notice of the 0.19 one, kept as 0.20 keeps it: its body, and the entry naming it. */
	const enter = async () => {
		await keep({ bodies, queue }, told as never, now);
		kept.clear();
		return entryOf(idOf(bodyOf(told as never)));
	};
	/** Keeps a body and an entry for `one`, answering the entry. */
	const keepOne = async (one: Notice) => {
		const kept = await keep({ bodies, queue }, one, now);
		if (kept === "erased") throw new Error("erased");
		return kept.entry;
	};
	/** The time each entry waits for. */
	const waits = async () =>
		(await entries()).map((e) => (JSON.parse(e) as { after?: number }).after);
	return {
		notices,
		notice,
		told: told as unknown as Notice,
		made,
		enter,
		keepOne,
		waits,
		bodies,
		erased,
		log,
		over: () => log.lines().filter((l) => l.event === "rp-logout.notice_over_share"),
		pending,
		queue,
		entries,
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
		stick: (to: boolean) => {
			stuck = to;
		},
		hold: (to: boolean) => {
			held = to;
		},
	};
}

/** A count of each client's notices against `share`, answering as `share` does, with the clients it was asked about. */
function countOf(share = 1000) {
	const counts = new Map<string, number>();
	const asked: string[] = [];
	const count: Share = async (client) => {
		asked.push(client);
		const n = counts.get(client) ?? 0;
		if (n >= share) return "over";
		counts.set(client, n + 1);
		return "within";
	};
	return { count, asked };
}

/** A notice for `client` made at `made`, another than the one `noticesFor` keeps. */
const another = (made: number, jti: string, client = "app"): Notice => ({
	client,
	session: `s-${jti}`,
	subject: "alice",
	until: made + notifyMs,
	jti,
});

it("waits a sweep's interval after a failed try before sending a notice again, whether the client answers it is unavailable or no answer comes [oidc-bcl-2.5-a]", async () => {
	for (const failing of [unavailable, noAnswer]) {
		const t = noticesFor([failing]);
		await t.notices.deliver([await t.enter()]);
		expect(t.sent).toEqual([uri]);
		// Its entry replaced with the time before which it is not tried; the body unchanged.
		expect(await t.waits()).toEqual([t.made + retryMs]);
		t.advance(retryMs - 1);
		await t.notices.sweep();
		expect(t.sent).toEqual([uri]);
		t.advance(1);
		await t.notices.sweep();
		expect([t.sent.length, await t.waits()]).toEqual([2, []]);
	}
});

it("waits again after each failed try, a sweep's interval after it was last due", async () => {
	const t = noticesFor([unavailable, async () => 429]);
	await t.notices.deliver([await t.enter()]);
	t.advance(retryMs);
	await t.notices.sweep();
	expect(t.sent).toHaveLength(2);
	expect(await t.waits()).toEqual([t.made + 2 * retryMs]);
	t.advance(retryMs - 1);
	await t.notices.sweep();
	expect(t.sent).toHaveLength(2);
	t.advance(1);
	await t.notices.sweep();
	expect([t.sent.length, await t.waits()]).toEqual([3, []]);
});

it("delivers one notice twice, with one jti, where two tries come at once, and keeps one entry for it [oidc-bcl-2.5-a]", async () => {
	const t = noticesFor();
	const entry = await t.enter();
	// Each try fails a few milliseconds after the other, as on two hosts.
	const later = async () => {
		t.advance(7);
		return 503;
	};
	t.answers.push(later, later);
	await Promise.all([t.notices.deliver([entry]), t.notices.deliver([entry])]);
	expect(t.sent).toEqual([uri, uri]);
	expect(await t.waits()).toEqual([t.made + retryMs]);
});

it("moves a 0.19 notice whose try failed to a body and an entry, writing nothing to the 0.19 notices", async () => {
	const t = noticesFor([unavailable, unavailable]);
	// A 0.19 notice without a time to wait for, found by a sweep ten intervals late.
	t.advance(10 * retryMs);
	await t.notices.sweep();
	expect([t.sent.length, t.kept()]).toEqual([1, []]);
	// Due a sweep's interval after it was made: already past, so the next sweep tries its entry.
	expect(await t.waits()).toEqual([t.made + retryMs]);
	await t.notices.sweep();
	expect([t.sent.length, await t.waits()]).toEqual([2, [t.made + 2 * retryMs]]);
	await t.notices.sweep();
	expect([t.sent.length, await t.waits(), t.kept()]).toEqual([3, [], []]);
});

it("delivers an entry's notice from its body, then removes the body, then the entry", async () => {
	const t = noticesFor();
	const one = {
		client: "app",
		session: "s-2",
		subject: "alice",
		until: t.now() + 60_000,
		jti: "j-2",
	};
	expect(await keep(t, one, t.now())).toEqual({ entry: entryOf(idOf(bodyOf(one))) });
	await t.notices.sweep();
	expect(t.sent).toEqual([uri, uri]);
	expect([await t.bodies.read(idOf(bodyOf(one))), await t.entries()]).toEqual([undefined, []]);
});

it("does an entry whose body is gone, or does not hash to its id, sending nothing from it", async () => {
	const t = noticesFor();
	const one = { client: "app", session: "s-2", subject: "alice", until: t.now() + 60_000 };
	await t.queue.add(entryOf("no-such-body"));
	await t.bodies.create("not-its-id", bodyOf(one), 60_000, "alice");
	await t.queue.add(entryOf("not-its-id"));
	await t.notices.sweep();
	// The 0.19 notice alone is sent.
	expect(t.sent).toEqual([uri]);
	expect([await t.bodies.read("not-its-id"), await t.entries()]).toEqual([undefined, []]);
});

it("tries each notice kept nowhere once, naming no subject, and throws NoticeUnsent where one would be tried again", async () => {
	const t = noticesFor([unavailable]);
	const one = { client: "app", session: "s-2", subject: "alice", until: t.now() + 60_000 };
	await expect(t.notices.tellOnce([one])).rejects.toMatchObject({
		name: "NoticeUnsent",
		clients: ["app"],
		message: expect.not.stringContaining("alice"),
	});
	await t.notices.tellOnce([one]);
	expect([t.sent.length, await t.entries()]).toEqual([2, []]);
});

it("leaves a body of a format it does not know, under its own id, neither sent nor removed", async () => {
	const t = noticesFor();
	const newer = JSON.stringify({
		format: 2,
		client: "app",
		session: "s-2",
		subject: "alice",
		until: t.now() + 60_000,
	});
	await t.bodies.create(idOf(newer), newer, 60_000, "alice");
	await t.queue.add(entryOf(idOf(newer)));
	// The 0.19 notice alone is sent; the newer body's try is counted failed, for a newer host.
	expect(await t.notices.sweep()).toEqual({ failed: 1 });
	expect([t.sent, await t.bodies.read(idOf(newer)), await t.entries()]).toEqual([
		[uri],
		newer,
		[entryOf(idOf(newer))],
	]);
});

it("does a 0.19 notice whose try failed and whose subject is erased, keeping nothing, counted as no failure", async () => {
	const t = noticesFor([unavailable]);
	t.erased.add("alice");
	expect(await t.notices.sweep()).toEqual({ failed: 0 });
	expect([t.sent, t.kept(), await t.entries()]).toEqual([[uri], [], []]);
	expect(t.log.lines().map((l) => [l.event, l.fields])).toEqual([
		["rp-logout.notice_unkept", { client: "app", told: "false" }],
	]);
});

it("moves both strings v0.19.1 keeps for one notice, made and tried again, to one body, delivered once", async () => {
	const t = noticesFor();
	// As v0.19.1's `closing` writes a notice, and its `later` keeps it after a failed try.
	const made =
		'{"client":"app","session":"s-9","subject":"alice","until":1800086400000,"jti":"j-9"}';
	const later =
		'{"client":"app","session":"s-9","subject":"alice","until":1800086400000,"jti":"j-9","after":1800000060000}';
	const stores = { bodies: t.bodies, queue: t.queue, pending: t.pending };
	for (const notice of [made, later]) {
		expect(await move(stores, notice, t.log.log, t.now())).toHaveProperty("entry");
	}
	t.advance(retryMs);
	await t.notices.sweep();
	// The fixture's own 0.19 notice, and the one body: its first entry delivers it, the second meets none.
	expect([t.sent.length, await t.entries()]).toEqual([2, []]);
});

it("keeps a notice its client fails to wait only within the client's share, and gives up one over it, its body then its entry, logged with the client", async () => {
	const counted = countOf(2);
	const t = noticesFor([unavailable, unavailable, unavailable], { share: counted.count });
	const [second, third] = [another(t.made, "j-2"), another(t.made, "j-3")];
	await t.notices.deliver([await t.enter(), await t.keepOne(second), await t.keepOne(third)]);
	expect(t.sent).toHaveLength(3);
	expect(await t.waits()).toEqual([t.made + retryMs, t.made + retryMs]);
	expect([
		await t.bodies.read(idOf(bodyOf(second))),
		await t.bodies.read(idOf(bodyOf(third))),
	]).toEqual([bodyOf(second), undefined]);
	expect(t.over()).toEqual([
		{ level: "warn", event: "rp-logout.notice_over_share", fields: { client: "app" } },
	]);
	// Counted by client.
	expect(counted.asked).toEqual(["app", "app", "app"]);
});

it("counts a notice once, at its first failure that is the client's, and nothing a client takes at once", async () => {
	const counted = countOf(1);
	const t = noticesFor([async () => 200, unavailable, unavailable, unavailable], {
		share: counted.count,
	});
	const taken = await t.keepOne(another(t.made, "j-0"));
	await t.notices.deliver([taken, await t.enter()]);
	expect(counted.asked).toHaveLength(1);
	for (const _ of [1, 2]) {
		t.advance(retryMs);
		await t.notices.sweep();
	}
	expect([t.sent.length, counted.asked.length]).toEqual([4, 1]);
	expect(await t.waits()).toEqual([t.made + 3 * retryMs]);
});

it("another client's share is its own", async () => {
	const t = noticesFor([unavailable, unavailable], { share: countOf(1).count });
	const other = await t.keepOne(another(t.made, "j-2", "other"));
	await t.notices.deliver([await t.enter(), other]);
	expect(await t.waits()).toEqual([t.made + retryMs, t.made + retryMs]);
});

it("keeps a failed notice to wait, uncounted, where its share cannot be counted", async () => {
	const t = noticesFor([unavailable, async () => 200], { share: async () => "uncounted" });
	await t.notices.deliver([await t.enter()]);
	expect(await t.waits()).toEqual([t.made + retryMs]);
	t.advance(retryMs);
	await t.notices.sweep();
	expect([t.sent.length, await t.entries()]).toEqual([2, []]);
});

it("counts only the client's own failures: its asking again, or no answer from it but for outbound's own load", async () => {
	const failing = (failure: OutboundFailure) => async (): Promise<number> => {
		throw new OutboundUnavailable(failure);
	};
	for (const own of [
		unavailable,
		async () => 429,
		async () => 408,
		failing("timeout"),
		failing("unreachable"),
		failing("too-large"),
		failing("unsupported-answer"),
		failing("proxy-refused"),
	]) {
		const counted = countOf();
		const t = noticesFor([own], { share: counted.count });
		await t.notices.deliver([await t.enter()]);
		expect([counted.asked.length, await t.waits()]).toEqual([1, [t.made + retryMs]]);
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
		const counted = countOf();
		const t = noticesFor([...answers], { share: counted.count, ...more });
		const entry = await t.enter();
		await t.notices.deliver([entry]);
		expect([counted.asked, await t.entries()]).toEqual([[], [entry]]);
	}
	// Tried again at the next sweep, with no wait: outbound free again, it goes.
	const t = noticesFor([busy]);
	await t.notices.deliver([await t.enter()]);
	await t.notices.sweep();
	expect([t.sent.length, await t.entries()]).toEqual([2, []]);
});

it("counts a notice once its wait is kept: where the store cannot keep it, neither is it counted", async () => {
	const counted = countOf();
	const t = noticesFor([unavailable, unavailable, unavailable, unavailable], {
		share: counted.count,
	});
	const entry = await t.enter();
	t.fill(true);
	await t.notices.deliver([entry]);
	await t.notices.sweep();
	expect([counted.asked.length, await t.entries()]).toEqual([0, [entry]]);
	t.fill(false);
	await t.notices.sweep();
	expect(counted.asked).toHaveLength(1);
	t.advance(retryMs);
	await t.notices.sweep();
	expect([t.sent.length, counted.asked.length]).toEqual([4, 1]);
});

it("counts a notice once where its old entry outlives its replacement: tried again as its first failure, the same replacement kept once", async () => {
	const counted = countOf();
	const t = noticesFor([unavailable, unavailable], { share: counted.count });
	const entry = await t.enter();
	t.stick(true);
	await t.notices.deliver([entry]);
	expect([counted.asked.length, (await t.entries()).length]).toEqual([0, 2]);
	t.stick(false);
	await t.notices.sweep();
	expect([t.sent.length, counted.asked.length, await t.waits()]).toEqual([
		2,
		1,
		[t.made + retryMs],
	]);
});

it("counts no notice that already carries a wait: a 0.19 notice tried before, moved by a try or by the drain", async () => {
	const counted = countOf();
	const t = noticesFor([unavailable, unavailable, unavailable, unavailable], {
		share: counted.count,
	});
	const tried = (jti: string) =>
		JSON.stringify({ ...t.told, session: `s-${jti}`, jti, after: t.made });
	await t.pending.done(t.notice);
	await t.pending.add(tried("j-w"));
	// Moved as the drain moves it, keeping its own wait.
	await move(
		{ bodies: t.bodies, queue: t.queue, pending: t.pending },
		tried("j-d"),
		t.log.log,
		t.now(),
	);
	await t.notices.sweep();
	expect([t.sent.length, t.kept(), await t.waits()]).toEqual([
		2,
		[],
		[t.made + retryMs, t.made + retryMs],
	]);
	t.advance(retryMs);
	await t.notices.sweep();
	expect([t.sent.length, counted.asked]).toEqual([4, []]);
});

it("counts a 0.19 notice at its first failure that is the client's, as its try moves it, and gives it up over the share, its body then its entry", async () => {
	const counted = countOf(1);
	const t = noticesFor([unavailable, unavailable], { share: counted.count });
	// Another of the client's notices already waits, counted.
	await t.notices.deliver([await t.keepOne(another(t.made, "j-2"))]);
	await t.notices.sweep();
	expect([t.sent.length, counted.asked.length, t.kept()]).toEqual([2, 2, []]);
	expect([await t.bodies.read(idOf(bodyOf(t.told))), await t.waits()]).toEqual([
		undefined,
		[t.made + retryMs],
	]);
	expect(t.over()).toEqual([
		{ level: "warn", event: "rp-logout.notice_over_share", fields: { client: "app" } },
	]);
});

it("leaves a 0.19 notice as it was, uncounted and not moved, where its try fails on this side, tried again at the next sweep", async () => {
	const counted = countOf();
	const busy = async (): Promise<number> => {
		throw new OutboundUnavailable("busy");
	};
	const t = noticesFor([busy], { share: counted.count });
	await t.notices.sweep();
	expect([counted.asked, t.kept(), await t.entries()]).toEqual([[], [JSON.parse(t.notice)], []]);
	await t.notices.sweep();
	expect([t.sent.length, t.kept(), await t.entries()]).toEqual([2, [], []]);
});

it("logs a notice given up over its client's share once its body is gone, and not where the body cannot be removed", async () => {
	const t = noticesFor([unavailable, unavailable], { share: countOf(1).count });
	await t.notices.deliver([await t.keepOne(another(t.made, "j-2"))]);
	t.hold(true);
	await t.notices.deliver([await t.enter()]);
	expect([t.over(), await t.waits()]).toEqual([[], [t.made + retryMs, t.made + retryMs]]);
});

it("counts a 0.19 notice once its move is kept: where the store cannot keep it, it stays as it was, uncounted", async () => {
	const counted = countOf();
	const t = noticesFor([unavailable, unavailable], { share: counted.count });
	t.fill(true);
	await t.notices.sweep();
	expect([counted.asked, t.kept(), await t.entries()]).toEqual([[], [JSON.parse(t.notice)], []]);
	t.fill(false);
	await t.notices.sweep();
	expect([t.sent.length, counted.asked.length, t.kept(), await t.waits()]).toEqual([
		2,
		1,
		[],
		[t.made + retryMs],
	]);
});

it("keeps a 0.19 notice its client fails to wait, uncounted, where its share cannot be counted, and never counts it after", async () => {
	let down = true;
	const asked: string[] = [];
	const share: Share = async (client) => {
		asked.push(client);
		return down ? "uncounted" : "within";
	};
	const t = noticesFor([unavailable, unavailable], { share });
	await t.notices.sweep();
	expect([asked.length, t.kept(), await t.waits()]).toEqual([1, [], [t.made + retryMs]]);
	down = false;
	t.advance(retryMs);
	await t.notices.sweep();
	expect([t.sent.length, asked.length, await t.waits()]).toEqual([2, 1, [t.made + 2 * retryMs]]);
});

it("keeps a notice to wait, never counted after, where its count throws", async () => {
	const asked: string[] = [];
	const share: Share = async (client) => {
		asked.push(client);
		throw new TypeError("rate-limit: refused");
	};
	const t = noticesFor([unavailable, unavailable], { share });
	await t.notices.deliver([await t.enter()]);
	expect([asked.length, await t.waits()]).toEqual([1, [t.made + retryMs]]);
	t.advance(retryMs);
	expect(await t.notices.sweep()).toEqual({ failed: 1 });
	expect([t.sent.length, asked.length, await t.waits()]).toEqual([2, 1, [t.made + 2 * retryMs]]);
	// A 0.19 notice alike: moved, carrying its wait.
	const old = noticesFor([unavailable], { share });
	await old.notices.sweep();
	expect([asked.length, old.kept(), await old.waits()]).toEqual([2, [], [old.made + retryMs]]);
});

it("signs the logout token with the algorithm of the client's ID tokens, asked with its record at each try [oidc-bcl-2.6-a]", async () => {
	const named = ["ES384", "RS256"];
	const asked: string[] = [];
	const signed: unknown[] = [];
	const h = noticesFor([unavailable], {
		idTokenAlgOf: (client) => {
			asked.push(client.id);
			return named[asked.length - 1] ?? "";
		},
		keys: {
			sign: async (_, typ, by) => {
				signed.push([typ, by]);
				return "token";
			},
		},
	});
	await h.enter();
	await h.notices.sweep();
	h.advance(retryMs);
	await h.notices.sweep();
	expect(asked).toEqual(["app", "app"]);
	expect(signed).toEqual(named.map((algorithm) => ["logout+jwt", { algorithm }]));
});
