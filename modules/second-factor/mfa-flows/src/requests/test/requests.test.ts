import { jsonAnswer } from "@mod/http";
import { testRequest } from "@mod/http/testing";
import { Unavailable } from "@mod/kernel";
import type { Admission } from "@mod/mfa-entry";
import type { AuthContext, Entry, EntryLevel, Session, Sessions } from "@mod/session";
import { describe, expect, it } from "vitest";
import type { Transaction } from "../../transactions/records.ts";
import { field, managingBy, postedTransaction, proofOf, revokedSince } from "../requests.ts";

const posted = (
	body: Readonly<Record<string, unknown>> | undefined,
	header?: string,
	query?: Readonly<Record<string, string>>,
) =>
	testRequest({
		method: "POST",
		...(body ? { json: body } : {}),
		...(header ? { headers: new Map([["mfa-transaction", header]]) } : {}),
		...(query ? { query: new Map(Object.entries(query).map(([k, v]) => [k, [v]])) } : {}),
	});

describe("a value a POST names", () => {
	it("is read from its body alone, never its query", () => {
		expect(field(posted({ kind: "totp" }), "kind")).toBe("totp");
		expect(field(posted({}, undefined, { kind: "totp" }), "kind")).toBeUndefined();
	});
});

describe("the transaction a POST names", () => {
	it("is its body's or its header's, the same where both name it", () => {
		expect(postedTransaction(posted({ transaction_id: "t1" }))).toBe("t1");
		expect(postedTransaction(posted(undefined, "t1"))).toBe("t1");
		expect(postedTransaction(posted({ transaction_id: "t1" }, "t1"))).toBe("t1");
	});

	it("is none where neither names one, and refused where the two differ", () => {
		expect(postedTransaction(posted({}))).toBeUndefined();
		expect(postedTransaction(posted({ transaction_id: "t1" }, "t2"))).toBe(false);
	});

	it("is never read from the query", () => {
		expect(postedTransaction(posted({}, undefined, { transaction_id: "t1" }))).toBeUndefined();
	});
});

describe("the proof a POST sends", () => {
	it("is a string as it is, and an object as its JSON text", () => {
		expect(proofOf(posted({ proof: "123456" }))).toBe("123456");
		expect(proofOf(posted({ proof: { id: "c", type: "public-key" } }))).toBe(
			'{"id":"c","type":"public-key"}',
		);
	});

	it("is none where it is an array, a number or missing", () => {
		expect(proofOf(posted({ proof: ["a"] }))).toBeUndefined();
		expect(proofOf(posted({ proof: 7 }))).toBeUndefined();
		expect(proofOf(posted({}))).toBeUndefined();
	});
});

describe("whether a transaction's subject was revoked since", () => {
	const t = { subject: "ola", startedAt: 1_000 } as Transaction;

	it("asks for the subject, from when the transaction started", async () => {
		const asked: unknown[] = [];
		const check = async (subject: string, since: number) => {
			asked.push([subject, since]);
			return "revoked" as const;
		};
		expect(await revokedSince({ check }, t)).toBe(true);
		expect(asked).toEqual([["ola", 1_000]]);
	});

	it("is not where the subject stands", async () => {
		expect(await revokedSince({ check: async () => "valid" as const }, t)).toBe(false);
	});
});

describe("a session's own enrolment", () => {
	const session = { id: "h1", context: { subject: "ola" } as AuthContext } satisfies Session;
	/** The door over an entry, and what it asked: the levels entered at and the subjects judged. */
	const doorOver = (entry: Entry, judged: () => Promise<Admission>) => {
		const levels: EntryLevel[] = [];
		const judgedFor: string[] = [];
		const sessions = {
			enterFor: async (_request: unknown, level: EntryLevel) => {
				levels.push(level);
				return entry;
			},
		} as unknown as Sessions;
		const door = managingBy({
			mayBind: (context) => {
				judgedFor.push(context.subject);
				return judged();
			},
		});
		return { enter: () => door(sessions, testRequest()), levels, judgedFor };
	};
	const entered = { kind: "entered", session, endsAt: 1 } as const;

	it("enters at the level that grants nothing, then binds by mfa-entry's judgement, never at credentials", async () => {
		const door = doorOver(entered, async () => ({ kind: "admit" }));
		expect(await door.enter()).toBe(session);
		expect(door.levels).toEqual(["none"]);
		expect(door.judgedFor).toEqual(["ola"]);
	});

	it("answers the judgement's short as 403 with its answer, passed on unread", async () => {
		const answer = { error: "step_up_required" };
		const door = doorOver(entered, async () => ({ kind: "short", answer }));
		expect(await door.enter()).toEqual(jsonAnswer(403, answer));
	});

	it("refuses an entry that did not enter, never asking the judgement", async () => {
		const short = { kind: "short", requirement: "x", answer: { error: "x_required" } } as const;
		for (const [entry, answer] of [
			[{ kind: "absent" }, jsonAnswer(401, { error: "login_required" })],
			[short, jsonAnswer(403, { error: "x_required" })],
		] as const) {
			const door = doorOver(entry, async () => ({ kind: "admit" }));
			expect(await door.enter()).toEqual(answer);
			expect(door.judgedFor).toEqual([]);
		}
	});

	it("passes on a judgement that cannot be made", async () => {
		const door = doorOver(entered, async () => {
			throw new Unavailable("factors");
		});
		await expect(door.enter()).rejects.toBeInstanceOf(Unavailable);
	});
});
