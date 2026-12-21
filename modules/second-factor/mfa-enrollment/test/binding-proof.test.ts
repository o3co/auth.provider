import { testRequest } from "@mod/http/testing";
import { defineModule, Unavailable } from "@mod/kernel";
import { bindingProofs } from "@mod/mfa-binding-proof";
import { factorKinds, type Sending } from "@mod/mfa-extensions";
import { factorManaging } from "@mod/mfa-managing";
import { factorReading } from "@mod/mfa-reading";
import { sessions } from "@mod/session";
import { revocations } from "@mod/subject-revocation";
import { afterEach, describe, expect, it } from "vitest";
import {
	clock,
	during,
	factorsDown,
	serve,
	sessionsDown,
	takingTheCodesPlace,
	transactionCookie,
} from "./harness.ts";

/** How the binding proof answers its next send, and whether it can read what it checks; each sent one keeps its own code. */
const contact = { sent: 0, answer: undefined as Sending | undefined, unreadable: false };
/** A binding proof asked of every subject: it sends a code and takes that code back. */
const contactProof = defineModule({ name: "contact-proof", replicaSafe: false, takes: [] }, (m) => [
	m.contribute(bindingProofs).by(() => ({
		name: "contact",
		available: async () => true,
		send: async () => {
			contact.sent++;
			return contact.answer ?? { kind: "sent", show: { to: "c***" }, kept: `c-${contact.sent}` };
		},
		check: async (_subject, kept, proof) => {
			if (contact.unreadable) throw new Unavailable("contact");
			return proof === kept;
		},
	})),
]);
/** A binding proof composed but available to no subject, as one asking for an address the subject lacks. */
const absentProof = defineModule({ name: "absent-proof", replicaSafe: true, takes: [] }, (m) => [
	m.contribute(bindingProofs).by(() => ({
		name: "absent",
		available: async () => false,
		send: async () => ({ kind: "refused" as const }),
		check: async () => false,
	})),
]);
/** A counting kind that refuses to give a secret while `limited`. */
const told = { limited: false };
const toldKind = defineModule({ name: "kind-told", replicaSafe: false, takes: [] }, (m) => [
	m.contribute(factorKinds).by(() => ({
		kind: "told",
		amr: ["otp"],
		addsSecondFactor: true,
		guessable: true,
		counts: true,
		enroll: async () => (told.limited ? { kind: "limited" as const } : { secret: "t1", show: {} }),
		verify: async () => ({ kind: "invalid" as const }),
	})),
]);
/** A counting kind declaring two amr values; a proof adds one. */
const pairKind = defineModule({ name: "kind-pair", replicaSafe: true, takes: [] }, (m) => [
	m.contribute(factorKinds).by(() => ({
		kind: "pair",
		amr: ["hwk", "swk"],
		addsSecondFactor: true,
		guessable: false,
		counts: true,
		enroll: async () => ({ secret: "p1", show: {} }),
		verify: async (secret: string, _state: unknown, proof: string) =>
			proof === secret
				? { kind: "valid" as const, state: null, amr: ["hwk"] }
				: { kind: "invalid" as const },
	})),
]);
/** A kind that does not count and adds no `mfa`, as email's is by default: a way back a subject binds. */
const mailedKind = defineModule({ name: "kind-mailed", replicaSafe: true, takes: [] }, (m) => [
	m.contribute(factorKinds).by(() => ({
		kind: "mailed",
		amr: ["email"],
		addsSecondFactor: false,
		guessable: true,
		counts: false,
		enroll: async () => ({ secret: "m1", show: {} }),
		verify: async (secret: string, _state: unknown, proof: string) =>
			proof === secret ? { kind: "valid" as const, state: null } : { kind: "invalid" as const },
	})),
]);
afterEach(() => {
	contact.answer = undefined;
	contact.unreadable = false;
	told.limited = false;
});

type Served = Awaited<ReturnType<typeof serve>>;
/** Whether recovery codes were ever written, or a factor taken back, for the subject. */
const codesTouched = (s: Served, subject: string) =>
	s.events
		.filter((e) => e.subject === subject)
		.some((e) => e.kind === "mfa.recovery_codes.generated" || e.kind === "mfa.factor.removed");
/** The amr of the browser's session. */
const amrOf = async (s: Served) => {
	const cookie = `__Host-session=${s.jar().get("__Host-session")}`;
	const request = testRequest({ headers: new Map([["cookie", cookie]]) });
	return (await s.app.get(sessions).enter(request))?.context.amr;
};
/** Passes the binding proof in the transaction, then binds a factor of the kind there. */
const boundOnProof = async (s: Served, tx: string, kind = "code") => {
	const enroll = (more: Record<string, string>) =>
		s.call("POST", "/session/mfa/enrollment", { kind, transaction_id: tx, ...more });
	const begun = await enroll({ proof: `c-${contact.sent}` });
	const proof = kind === "code" ? `${begun.body.secret}:0` : kind === "mailed" ? "m1" : "p1";
	return s.call("POST", "/session/mfa/enrollment/complete", { transaction_id: tx, proof });
};

describe("a binding proof before a first factor", () => {
	it("lets a login's first factor bound on it finish that login, adding what the factor proves", async () => {
		const s = await serve({ mode: "required" }, [contactProof]);
		const { tx } = await s.heldLogin("noa");
		await s.call("POST", "/session/mfa/enrollment", { kind: "code", transaction_id: tx });
		const done = await boundOnProof(s, tx);
		expect([done.status, done.body.redirect_to]).toEqual([200, "https://app.example/back"]);
		expect([(done.body.factor as { kind: string }).kind, done.body.recovery_codes]).toEqual([
			"code",
			expect.any(Array),
		]);
		expect(await amrOf(s)).toEqual(["pwd", "otp", "mfa"]);
	});

	it("goes on with a binding whose transaction a host writing format 1 kept: its challenge, proof and completion", async () => {
		const s = await serve({ mode: "required" }, [contactProof]);
		/** Writes the transaction as format 1 did: the binding's fields at the top, no format. */
		const asFormatOne = (tx: string) =>
			s.kept.transactions.update(tx, (record) => {
				const {
					format: _,
					held,
					...rest
				} = record as unknown as {
					format?: number;
					held?: object;
				};
				return { value: { ...rest, ...held } as never };
			});
		const { tx } = await s.heldLogin("ola");
		await s.call("POST", "/session/mfa/enrollment", { kind: "code", transaction_id: tx });
		await asFormatOne(tx);
		const again = await s.call("POST", "/session/mfa/challenge", { transaction_id: tx });
		expect(again.status).toBe(200);
		const begun = await s.call("POST", "/session/mfa/enrollment", {
			kind: "code",
			transaction_id: tx,
			proof: `c-${contact.sent}`,
		});
		expect(begun.status).toBe(200);
		await asFormatOne(tx);
		const done = await s.call("POST", "/session/mfa/enrollment/complete", {
			transaction_id: tx,
			proof: `${begun.body.secret}:0`,
		});
		expect([done.status, done.body.redirect_to]).toEqual([200, "https://app.example/back"]);
		expect(await amrOf(s)).toEqual(["pwd", "otp", "mfa"]);
	});

	it("binds a kind that does not count under optional alone, raising no session; under required, 400 unknown kind", async () => {
		const s = await serve({ mode: "required" }, [contactProof, mailedKind]);
		const { tx } = await s.heldLogin("una");
		const atLogin = { kind: "mailed", transaction_id: tx };
		const refused = await s.call("POST", "/session/mfa/enrollment", atLogin);
		expect([refused.status, refused.body.error_description]).toEqual([400, "unknown kind"]);
		const optional = await serve({}, [contactProof, mailedKind]);
		await optional.signIn("uli");
		const old = optional.jar().get("__Host-session");
		const asked = await optional.call("POST", "/session/mfa/enrollment", { kind: "mailed" });
		const inSession = await boundOnProof(optional, String(asked.body.transaction), "mailed");
		expect([inSession.status, (inSession.body.factor as { kind: string }).kind]).toEqual([
			200,
			"mailed",
		]);
		expect(optional.jar().get("__Host-session")).toBe(old);
		expect(await amrOf(optional)).toEqual(["pwd"]);
	});

	it("counts a factor whose kind declares several amr values at once, by the amr its first proof adds", async () => {
		const s = await serve({ mode: "required" }, [contactProof, pairKind]);
		const { tx } = await s.heldLogin("pam");
		await s.call("POST", "/session/mfa/enrollment", { kind: "pair", transaction_id: tx });
		const atLogin = await boundOnProof(s, tx, "pair");
		expect([atLogin.status, atLogin.body.redirect_to]).toEqual([200, "https://app.example/back"]);
		expect(await amrOf(s)).toEqual(["pwd", "hwk", "mfa"]);
		await s.signIn("quin");
		const old = s.jar().get("__Host-session");
		const asked = await s.call("POST", "/session/mfa/enrollment", { kind: "pair" });
		expect((await boundOnProof(s, String(asked.body.transaction), "pair")).status).toBe(200);
		expect(s.jar().get("__Host-session")).not.toBe(old);
		expect(await amrOf(s)).toEqual(["pwd", "hwk", "mfa"]);
	});

	it("raises the session a first factor is bound in on it, which may then change factors", async () => {
		const s = await serve({}, [contactProof]);
		await s.signIn("ora");
		const old = s.jar().get("__Host-session");
		const asked = await s.call("POST", "/session/mfa/enrollment", { kind: "code" });
		const done = await boundOnProof(s, String(asked.body.transaction));
		expect(done.status).toBe(200);
		expect(s.jar().get("__Host-session")).not.toBe(old);
		expect(await amrOf(s)).toEqual(["pwd", "otp", "mfa"]);
		const factor = (done.body.factor as { id: string }).id;
		// Changing a factor enters the session at the credential-changing level, then asks mfa.
		const cookie = `__Host-session=${s.jar().get("__Host-session") ?? ""}`;
		const request = testRequest({ headers: new Map([["cookie", cookie]]) });
		const entry = await s.app.get(sessions).enterFor(request, "credentials");
		expect(entry.kind).toBe("entered");
		expect(await s.app.get(factorManaging).rename("ora", factor, "a")).toBe("renamed");
	});

	/** The credentials entry of the session in the served browser, as a passkey's registration or an IdP's link enters. */
	const entryOf = async (s: Served) => {
		const cookie = `__Host-session=${s.jar().get("__Host-session") ?? ""}`;
		const request = testRequest({ headers: new Map([["cookie", cookie]]) });
		return s.app.get(sessions).enterFor(request, "credentials");
	};

	it("holds a session holding no factor short of changing credentials where a proof is composed, while its own first binding goes on behind the proof", async () => {
		const s = await serve({}, [contactProof]);
		await s.signIn("pia");
		expect(await entryOf(s)).toEqual({
			kind: "short",
			requirement: "mfa",
			answer: { error: "mfa_enrollment_required" },
		});
		const sent = contact.sent;
		const asked = await s.call("POST", "/session/mfa/enrollment", { kind: "code" });
		expect([asked.status, asked.body.error, contact.sent]).toEqual([
			403,
			"mfa_binding_proof_required",
			sent + 1,
		]);
		expect((await boundOnProof(s, String(asked.body.transaction))).status).toBe(200);
		expect((await entryOf(s)).kind).toBe("entered");
	});

	it("admits a recent sign-in to change credentials as before where no proof is composed", async () => {
		const s = await serve();
		await s.signIn("pia");
		expect((await entryOf(s)).kind).toBe("entered");
	});

	it("binds a first factor without the proof where none is available to the subject, the session then asked a step-up, which admits it", async () => {
		const s = await serve({}, [absentProof]);
		const short = (error: string) => ({ kind: "short", requirement: "mfa", answer: { error } });
		await s.signIn("quin");
		expect(await entryOf(s)).toEqual(short("mfa_enrollment_required"));
		// Bound without the proof, the factor counts from the next sign-in: the session is not raised.
		const { secret, done } = await s.enrollCode("quin");
		expect([done.status, await amrOf(s)]).toEqual([200, ["pwd"]]);
		expect(await entryOf(s)).toEqual(short("step_up_required"));
		const tx = String((await s.call("POST", "/session/mfa/step-up")).body.transaction);
		const info = await s.call("GET", "/session/mfa/transaction", { transaction_id: tx });
		const factors = info.body.factors as { id: string; kind: string }[];
		const factor = factors.find((f) => f.kind === "code")?.id;
		const proof = { transaction_id: tx, factor_id: factor, proof: `${secret}:1` };
		expect((await s.call("POST", "/session/mfa/verify", proof)).status).toBe(200);
		expect((await entryOf(s)).kind).toBe("entered");
	});

	it("writes no recovery codes when the session cannot be raised to show them", async () => {
		const s = await serve({}, [contactProof]);
		await s.signIn("rae");
		const asked = await s.call("POST", "/session/mfa/enrollment", { kind: "code" });
		sessionsDown.failNext("raise");
		const done = await boundOnProof(s, String(asked.body.transaction));
		expect([done.status, done.body.recovery_codes]).toEqual([503, undefined]);
		const held = await s.app.get(factorReading).held("rae");
		expect(held.map((f) => f.kind)).toEqual(["code"]);
		expect(codesTouched(s, "rae")).toBe(false);
	});

	it("answers 503 with the raised session's cookie when the codes cannot be written once it is raised", async () => {
		const s = await serve({}, [contactProof]);
		await s.signIn("rex");
		const old = s.jar().get("__Host-session");
		const asked = await s.call("POST", "/session/mfa/enrollment", { kind: "code" });
		during.entered = async () => factorsDown.failNext("update");
		const done = await boundOnProof(s, String(asked.body.transaction));
		expect([done.status, done.body.error]).toEqual([503, "temporarily_unavailable"]);
		// The raise retired the old cookie: the new one goes out with the failure.
		expect(s.jar().get("__Host-session")).not.toBe(old);
		expect(await amrOf(s)).toEqual(["pwd", "otp", "mfa"]);
		expect((await s.app.get(factorReading).held("rex")).map((f) => f.kind)).toEqual(["code"]);
	});

	it("closes a login's opened session and answers 409 clearing its transaction where another factor took the codes' place, the factor standing", async () => {
		const s = await serve({ mode: "required", "max-factors": 2 }, [contactProof]);
		const { tx } = await s.heldLogin("ned");
		await s.call("POST", "/session/mfa/enrollment", { kind: "code", transaction_id: tx });
		expect(transactionCookie(s.jar())).toBeDefined();
		takingTheCodesPlace();
		const done = await boundOnProof(s, tx);
		expect([done.status, done.body]).toEqual([409, { error: "mfa_factor_limit" }]);
		expect([s.jar().get("__Host-session"), transactionCookie(s.jar())]).toEqual([
			undefined,
			undefined,
		]);
		expect((await s.app.get(factorReading).held("ned")).map((f) => f.kind)).toEqual([
			"code",
			"code",
		]);
	});

	it("answers 409 with the raised session's cookie where another factor took the codes' place, the session staying raised", async () => {
		const s = await serve({ "max-factors": 2 }, [contactProof]);
		await s.signIn("ola");
		const old = s.jar().get("__Host-session");
		const asked = await s.call("POST", "/session/mfa/enrollment", { kind: "code" });
		takingTheCodesPlace();
		const done = await boundOnProof(s, String(asked.body.transaction));
		expect([done.status, done.body]).toEqual([409, { error: "mfa_factor_limit" }]);
		expect(s.jar().get("__Host-session")).not.toBe(old);
		expect(await amrOf(s)).toEqual(["pwd", "otp", "mfa"]);
	});

	it("answers the factor alone, writing no codes, where the raise finds no session or is not written", async () => {
		const s = await serve({}, [contactProof]);
		await s.signIn("pia");
		const gone = await s.call("POST", "/session/mfa/enrollment", { kind: "code" });
		during.raised = () => undefined;
		const unraised = await boundOnProof(s, String(gone.body.transaction));
		expect([unraised.status, (unraised.body.factor as { kind: string }).kind]).toEqual([
			200,
			"code",
		]);
		expect(unraised.body.recovery_codes).toBeUndefined();
		await s.signIn("pip");
		const asked = await s.call("POST", "/session/mfa/enrollment", { kind: "code" });
		during.raised = (answer) => answer && { ...answer, raised: false };
		const unwritten = await boundOnProof(s, String(asked.body.transaction));
		expect([unwritten.status, unwritten.body.recovery_codes]).toEqual([200, undefined]);
		expect([codesTouched(s, "pia"), codesTouched(s, "pip")]).toEqual([false, false]);
		expect((await s.app.get(factorReading).held("pip")).map((f) => f.kind)).toEqual(["code"]);
	});

	it("writes no recovery codes when a login's first factor cannot go on to show them", async () => {
		const s = await serve({ mode: "required" }, [contactProof]);
		const { tx } = await s.heldLogin("sam");
		await s.call("POST", "/session/mfa/enrollment", { kind: "code", transaction_id: tx });
		sessionsDown.failNext("open");
		const done = await boundOnProof(s, tx);
		expect([done.status, done.body.recovery_codes]).toEqual([503, undefined]);
		const held = await s.app.get(factorReading).held("sam");
		expect(held.map((f) => f.kind)).toEqual(["code"]);
		expect(codesTouched(s, "sam")).toBe(false);
	});

	it("closes the opened login and answers 503 when the codes cannot be written once it opened", async () => {
		const s = await serve({ mode: "required" }, [contactProof]);
		const { tx } = await s.heldLogin("sid");
		await s.call("POST", "/session/mfa/enrollment", { kind: "code", transaction_id: tx });
		during.entered = async () => factorsDown.failNext("update");
		const done = await boundOnProof(s, tx);
		expect([done.status, done.body.recovery_codes]).toEqual([503, undefined]);
		expect(s.jar().get("__Host-session")).toBeUndefined();
		expect((await s.app.get(factorReading).held("sid")).map((f) => f.kind)).toEqual(["code"]);
	});

	it("writes no recovery codes when a revocation completes while the session is raised, or the login goes on", async () => {
		const s = await serve({ mode: "required" }, [contactProof]);
		const revokedAsItEnters = (subject: string) => {
			clock.shift += 1000;
			during.entered = async () => {
				await s.app.get(revocations).record(subject);
				clock.shift += 1000;
			};
		};
		await s.signIn("uli");
		const asked = await s.call("POST", "/session/mfa/enrollment", { kind: "code" });
		revokedAsItEnters("uli");
		const raised = await boundOnProof(s, String(asked.body.transaction));
		expect([raised.status, raised.body.error, raised.body.recovery_codes]).toEqual([
			401,
			"login_required",
			undefined,
		]);
		expect((await s.app.get(factorReading).held("uli")).map((f) => f.kind)).toEqual(["code"]);
		const { tx } = await s.heldLogin("val");
		await s.call("POST", "/session/mfa/enrollment", { kind: "code", transaction_id: tx });
		revokedAsItEnters("val");
		const resumed = await boundOnProof(s, tx);
		expect([resumed.status, resumed.body.error, resumed.body.recovery_codes]).toEqual([
			401,
			"login_required",
			undefined,
		]);
		expect((await s.app.get(factorReading).held("val")).map((f) => f.kind)).toEqual(["code"]);
		expect([codesTouched(s, "uli"), codesTouched(s, "val")]).toEqual([false, false]);
	});

	it("asks it before a session's first factor begins, counts a wrong one as an attempt, and begins once it passes", async () => {
		const s = await serve({}, [contactProof]);
		await s.signIn("pia");
		const asked = await s.call("POST", "/session/mfa/enrollment", { kind: "code" });
		expect(asked.status).toBe(403);
		expect(asked.body).toMatchObject({
			error: "mfa_binding_proof_required",
			proof: "contact",
			to: "c***",
		});
		expect(asked.body).not.toHaveProperty("secret");
		const tx = String(asked.body.transaction);
		const enroll = (proof: string) =>
			s.call("POST", "/session/mfa/enrollment", { kind: "code", transaction_id: tx, proof });
		const wrong = await enroll("c-0");
		expect([wrong.status, wrong.body]).toEqual([
			401,
			{ error: "mfa_invalid", attempts_remaining: 4 },
		]);
		const begun = await enroll(`c-${contact.sent}`);
		expect([begun.status, begun.body.transaction, typeof begun.body.secret]).toEqual([
			200,
			tx,
			"string",
		]);
		const done = await s.call("POST", "/session/mfa/enrollment/complete", {
			transaction_id: tx,
			proof: `${begun.body.secret}:0`,
		});
		expect(done.status).toBe(200);
	});

	it("takes a pass once, only for the transaction and the kind it was proved for", async () => {
		const s = await serve({}, [contactProof, toldKind]);
		await s.signIn("rio");
		const start = async () =>
			String((await s.call("POST", "/session/mfa/enrollment", { kind: "code" })).body.transaction);
		const enroll = (tx: string, kind: string, proof?: string) =>
			s.call("POST", "/session/mfa/enrollment", {
				kind,
				transaction_id: tx,
				...(proof === undefined ? {} : { proof }),
			});
		const refused = { status: 403, body: { error: "mfa_binding_proof_required" } };
		const first = await start();
		// Proved for a kind that cannot begin now, the pass is kept for that kind alone.
		told.limited = true;
		expect((await enroll(first, "told", `c-${contact.sent}`)).status).toBe(429);
		told.limited = false;
		const challenged = await s.call("POST", "/session/mfa/challenge", { transaction_id: first });
		expect([challenged.status, challenged.body]).toEqual([200, {}]);
		expect(await enroll(first, "code")).toMatchObject(refused);
		const kept = (await s.kept.transactions.read(first)) as unknown as {
			held: { bindingPassed: unknown };
		};
		// Carried into another transaction, it begins nothing there.
		const second = await start();
		await s.kept.transactions.update(second, (record) => {
			const { held } = record as unknown as { held: object };
			return {
				value: { ...record, held: { ...held, bindingPassed: kept.held.bindingPassed } } as never,
			};
		});
		expect(await enroll(second, "told")).toEqual(refused);
		// Proved there, it begins once: the binding begun takes it.
		expect((await enroll(second, "code", `c-${contact.sent}`)).status).toBe(200);
		expect(await enroll(second, "code")).toMatchObject(refused);
	});

	it("refuses a kind it cannot bind before any binding proof is sent", async () => {
		const s = await serve({ mode: "required" }, [contactProof]);
		const { tx } = await s.heldLogin("ivy");
		const sent = contact.sent;
		for (const kind of ["none", "backup"]) {
			const refused = await s.call("POST", "/session/mfa/enrollment", { kind, transaction_id: tx });
			expect([refused.status, refused.body.error_description]).toEqual([400, "unknown kind"]);
		}
		expect(contact.sent).toBe(sent);
	});

	it("asks it within a login's first enrollment, and ends the transaction with the last attempt", async () => {
		const s = await serve({ mode: "required", "attempts-per-transaction": 2 }, [contactProof]);
		const { tx } = await s.heldLogin("rae");
		const enroll = (more: Record<string, string> = {}) =>
			s.call("POST", "/session/mfa/enrollment", { kind: "code", transaction_id: tx, ...more });
		const asked = await enroll();
		expect([asked.status, asked.body.error, asked.body.transaction]).toEqual([
			403,
			"mfa_binding_proof_required",
			tx,
		]);
		const proved = await enroll({ proof: `c-${contact.sent}` });
		expect(proved.status).toBe(200);
		const next = await s.heldLogin("sam");
		const other = (more: Record<string, string> = {}) =>
			s.call("POST", "/session/mfa/enrollment", {
				kind: "code",
				transaction_id: next.tx,
				...more,
			});
		await other();
		expect((await other({ proof: "c-0" })).body.attempts_remaining).toBe(1);
		expect((await other({ proof: "c-0" })).body.attempts_remaining).toBe(0);
		expect((await other({ proof: `c-${contact.sent}` })).status).toBe(400);
	});

	it("ends the transaction when it passes on the last attempt, beginning no binding that could not complete", async () => {
		const s = await serve({ mode: "required", "attempts-per-transaction": 2 }, [contactProof]);
		const { tx } = await s.heldLogin("lia");
		const enroll = (more: Record<string, string> = {}) =>
			s.call("POST", "/session/mfa/enrollment", { kind: "code", transaction_id: tx, ...more });
		await enroll();
		expect((await enroll({ proof: "c-0" })).body.attempts_remaining).toBe(1);
		const last = await enroll({ proof: `c-${contact.sent}` });
		expect([last.status, last.body.error_description]).toEqual([
			400,
			"unknown or expired transaction",
		]);
		const ended = await s.call("GET", "/session/mfa/transaction", { transaction_id: tx });
		expect(ended.status).toBe(400);
	});

	it("sends it again through the challenge route, where only the last one sent passes, and a limited resend leaves it standing", async () => {
		const s = await serve({}, [contactProof]);
		await s.signIn("uma");
		const asked = await s.call("POST", "/session/mfa/enrollment", { kind: "code" });
		const tx = String(asked.body.transaction);
		const first = contact.sent;
		const challenge = () => s.call("POST", "/session/mfa/challenge", { transaction_id: tx });
		const again = await challenge();
		expect([again.status, again.body]).toEqual([200, { proof: "contact", to: "c***" }]);
		const enroll = (proof: string) =>
			s.call("POST", "/session/mfa/enrollment", { kind: "code", transaction_id: tx, proof });
		expect((await enroll(`c-${first}`)).status).toBe(401);
		contact.answer = { kind: "limited" };
		expect((await challenge()).status).toBe(429);
		contact.answer = undefined;
		expect((await enroll(`c-${first + 1}`)).status).toBe(200);
		// The binding begun took the pass, so a new proof is sent.
		expect((await challenge()).body).toEqual({ proof: "contact", to: "c***" });
	});

	it("records each one sent, each wrong one and the one that passes, by the proof's name, never a code", async () => {
		const s = await serve({}, [contactProof]);
		await s.signIn("eva");
		s.events.length = 0;
		const asked = await s.call("POST", "/session/mfa/enrollment", { kind: "code" });
		const tx = String(asked.body.transaction);
		const enroll = (proof: string) =>
			s.call("POST", "/session/mfa/enrollment", { kind: "code", transaction_id: tx, proof });
		expect((await enroll("c-0")).status).toBe(401);
		await s.call("POST", "/session/mfa/challenge", { transaction_id: tx });
		expect((await enroll(`c-${contact.sent}`)).status).toBe(200);
		const judged = { kind: "contact", purpose: "enroll", source: "198.51.100.1" };
		expect(s.events.map((e) => [e.kind, e.subject, e.attributes])).toEqual([
			["mfa.challenge.sent", "eva", judged],
			["mfa.verify.failure", "eva", { ...judged, reason: "invalid" }],
			["mfa.challenge.sent", "eva", judged],
			["mfa.verified", "eva", judged],
		]);
		expect(JSON.stringify(s.events)).not.toContain("c-");
	});

	it("answers 503 to a proof it cannot judge, spending no attempt", async () => {
		const s = await serve({}, [contactProof]);
		await s.signIn("ida");
		const asked = await s.call("POST", "/session/mfa/enrollment", { kind: "code" });
		const tx = String(asked.body.transaction);
		const enroll = () =>
			s.call("POST", "/session/mfa/enrollment", {
				kind: "code",
				transaction_id: tx,
				proof: `c-${contact.sent}`,
			});
		contact.unreadable = true;
		expect(await enroll()).toEqual({ status: 503, body: { error: "temporarily_unavailable" } });
		const shown = await s.call("GET", "/session/mfa/transaction", { transaction_id: tx });
		expect(shown.body.attempts_remaining).toBe(5);
		contact.unreadable = false;
		expect((await enroll()).status).toBe(200);
	});

	it("answers a proof the sender limits 429, one it cannot give 403, and begins nothing", async () => {
		const s = await serve({}, [contactProof]);
		await s.signIn("tia");
		contact.answer = { kind: "limited" };
		const limited = await s.call("POST", "/session/mfa/enrollment", { kind: "code" });
		expect([limited.status, limited.body]).toEqual([429, { error: "rate_limited" }]);
		contact.answer = { kind: "refused" };
		const refused = await s.call("POST", "/session/mfa/enrollment", { kind: "code" });
		expect([refused.status, refused.body]).toEqual([
			403,
			{ error: "mfa_binding_proof_unavailable" },
		]);
	});
});
