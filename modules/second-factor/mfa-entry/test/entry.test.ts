import http from "@mod/http/module";
import { httpConfig, testRequest } from "@mod/http/testing";
import httpServer from "@mod/http-server/module";
import {
	assemble,
	BootRefused,
	contract,
	defineModule,
	isUnavailable,
	kernelConfig,
	type Module,
	Unavailable,
} from "@mod/kernel";
import { quietRuntime, recordingLog, takesUnused } from "@mod/kernel/testing";
import { type Enforcer, enforcers } from "@mod/mfa";
import {
	type FactorKind,
	type FirstBindingGate,
	factorKinds,
	firstBindingGates,
	secondFactorAmr,
} from "@mod/mfa-extensions";
import { type FactorReading, factorReading } from "@mod/mfa-reading";
import { sessionRules, sessions } from "@mod/session";
import { openedOf, sessionStandIn } from "@mod/session/testing";
import { type EntryRequirement, entryRequirements } from "@mod/session-requirements";
import sessionRequirements from "@mod/session-requirements/module";
import { subjectRevocationStandIn } from "@mod/subject-revocation/testing";
import { afterEach, describe, expect, it } from "vitest";
import { secondFactors } from "../src/contract.ts";
import entry from "../src/module.ts";

let shift = 0;
/** Where set, the clock stands at this time (before the shift), so a test can judge a window's very edge. */
let stopped: number | undefined;
/** `session`'s recent-authentication window, as its stand-in counts it. */
const recentMs = sessionRules.credentialsSecondsDefault * 1000;
const logged = recordingLog();
const runtime = quietRuntime({
	clock: { now: () => (stopped ?? Date.now()) + shift },
	log: logged.log,
});
afterEach(() => {
	shift = 0;
	stopped = undefined;
});

const kind = (counts: boolean, addsSecondFactor: boolean) =>
	({ kind: "k", amr: ["otp"], counts, addsSecondFactor }) as unknown as FactorKind;

/** mfa's decisions as the entry judgments ask them: the subjects holding a counting factor, or one unreadable. */
function decided(holding: Set<string>, required = false, unreadable = new Set<string>()) {
	const asked: string[] = [];
	const module = defineModule({ name: "factors-stand-in", replicaSafe: false, takes: [] }, (m) => [
		m.provide(factorReading).by(
			() =>
				({
					countingHeld: async (subject: string, at: string) => {
						asked.push(`${subject} ${at}`);
						if (unreadable.has(subject)) throw new Unavailable("mfa");
						return holding.has(subject);
					},
					secondFactorRequired: () => required,
				}) as unknown as FactorReading,
		),
	]);
	return { module, asked };
}

async function serve(
	holding = new Set<string>(),
	{ required = false, unreadable = new Set<string>(), kinds = [kind(true, true)] } = {},
	extra: Module[] = [],
) {
	const stand = decided(holding, required, unreadable);
	const kindsModule = defineModule({ name: "kinds", replicaSafe: true, takes: [] }, (m) =>
		kinds.map((k) => m.contribute(factorKinds).by(() => k)),
	);
	const input = {
		modules: [
			http,
			httpServer,
			sessionStandIn,
			sessionRequirements,
			subjectRevocationStandIn,
			stand.module,
			kindsModule,
			entry,
			...extra,
		],
		config: { ...kernelConfig(), ...httpConfig({ "public-origin": "https://as.example" }) },
		runtime,
	};
	const app = await assemble(input);
	const opened = app.get(sessions);
	const signedIn = async (
		subject: string,
		amr: string[],
		authenticatedAt: number | "unknown" = runtime.clock.now(),
	) => {
		const { cookies } = openedOf(
			await opened.open(testRequest(), {
				subject,
				amr,
				authenticatedAt,
				provenSince: runtime.clock.now(),
			}),
		);
		return withCookie(cookies[0] ?? "");
	};
	return { app, input, opened, signedIn, asked: stand.asked };
}

const withCookie = (set: string) =>
	testRequest({ headers: new Map([["cookie", set.split(";")[0] ?? ""]]) });

it("takes all it names, a second factor required or not", async () => {
	// Its own entry alone: another module's takes this composition leaves unused are its owner's to check.
	expect((await takesUnused((await serve()).input))["mfa-entry"]).toBeUndefined();
	expect(
		(await takesUnused((await serve(new Set(), { required: true })).input))["mfa-entry"],
	).toBeUndefined();
});

describe("the entry requirements a second factor sets", () => {
	it("judges using a session and changing credentials, under mfa's name", async () => {
		const seen = contract<readonly EntryRequirement[]>("seen");
		const reader = defineModule(
			{ name: "reader", replicaSafe: true, takes: [entryRequirements] },
			(m) => [m.provide(seen).by((c) => c.collect(entryRequirements))],
		);
		const { app } = await serve(new Set(), {}, [reader]);
		const mfa = app.get(seen).find((requirement) => requirement.name === "mfa");
		expect(mfa?.judges).toEqual(["use", "credentials"]);
	});

	it("asks a recent second factor to change credentials, and a second factor to use the session under required mode", async () => {
		const holding = new Set<string>();
		const { opened, signedIn } = await serve(holding, { required: true });
		const bare = await signedIn("bea", ["pwd"]);
		expect((await opened.enterFor(bare, "credentials")).kind).toBe("entered");
		expect((await opened.enterFor(bare, "use")).kind).toBe("short");
		holding.add("bea");
		expect((await opened.enterFor(bare, "credentials")).kind).toBe("short");
		const proved = await signedIn("bea", ["pwd", "otp", secondFactorAmr]);
		expect((await opened.enterFor(proved, "use")).kind).toBe("entered");
		expect((await opened.enterFor(proved, "credentials")).kind).toBe("entered");
		shift += recentMs + 1000;
		expect((await opened.enterFor(proved, "credentials")).kind).toBe("short");
		const raised = await opened.raise(proved, ["otp", secondFactorAmr]);
		const after = withCookie(raised?.cookies[0] ?? "");
		expect((await opened.enterFor(after, "credentials")).kind).toBe("entered");
	});

	it("never takes a sign-in at an unknown time as recent, a second factor it says it proved included", async () => {
		const { opened, signedIn } = await serve();
		const unknown = await signedIn("dee", ["fed"], "unknown");
		expect(await opened.enterFor(unknown, "credentials")).toMatchObject({ kind: "short" });
		const mapped = await signedIn("dee", ["fed", secondFactorAmr], "unknown");
		expect(await opened.enterFor(mapped, "credentials")).toMatchObject({ kind: "short" });
		const raised = await opened.raise(mapped, ["otp", secondFactorAmr]);
		const after = withCookie(raised?.cookies[0] ?? "");
		expect((await opened.enterFor(after, "credentials")).kind).toBe("entered");
	});

	it("takes only a raise that added a second factor as a recent second factor", async () => {
		const { opened, signedIn } = await serve(new Set(["cid"]));
		const request = await signedIn("cid", ["pwd"]);
		shift += recentMs + 1000;
		const raised = await opened.raise(request, ["pwd"]);
		const after = withCookie(raised?.cookies[0] ?? "");
		expect((await opened.enterFor(after, "credentials")).kind).toBe("short");
	});

	it("counts a second factor recent by session's one window: a fresh sign-in over an older proof is short", async () => {
		const { app, opened, signedIn } = await serve(new Set(["eve"]));
		const proved = await signedIn("eve", ["pwd", "otp", secondFactorAmr]);
		shift += recentMs + 1000;
		const raised = await opened.raise(proved, ["pwd"]);
		const fresh = withCookie(raised?.cookies[0] ?? "");
		expect((await opened.enterFor(fresh, "credentials")).kind).toBe("short");
		stopped = Date.now();
		const now = runtime.clock.now();
		const context = (at: number) =>
			({ subject: "eve", amr: [secondFactorAmr], authenticatedAt: at }) as never;
		expect(app.get(secondFactors).provenRecently(context(now - recentMs))).toBe(true);
		expect(app.get(secondFactors).provenRecently(context(now - recentMs - 1))).toBe(false);
	});

	it("asks mfa first at every credentials entry, so a store or a witness that cannot tell stops it", async () => {
		const { opened, signedIn, asked } = await serve(new Set(["fay"]), {
			unreadable: new Set(["gus"]),
		});
		const proved = await signedIn("fay", ["pwd", "otp", secondFactorAmr]);
		expect((await opened.enterFor(proved, "credentials")).kind).toBe("entered");
		expect(asked).toEqual(["fay credentials"]);
		const unread = await signedIn("gus", ["pwd", "otp", secondFactorAmr]);
		await expect(opened.enterFor(unread, "credentials")).rejects.toSatisfy(isUnavailable);
	});
});

it("takes only a second factor proven recently as proven, never a recent sign-in alone", async () => {
	const { app } = await serve();
	const now = runtime.clock.now();
	const at = (amr: string[], extra = {}) =>
		app.get(secondFactors).provenRecently({
			subject: "s",
			amr,
			authenticatedAt: now,
			provenSince: now,
			...extra,
		} as never);
	expect(at(["pwd"])).toBe(false);
	expect(at(["pwd", secondFactorAmr])).toBe(true);
	expect(at(["pwd"], { raisedAmr: ["otp", secondFactorAmr], raisedAt: now })).toBe(true);
	expect(at(["pwd", secondFactorAmr], { authenticatedAtUnknown: true })).toBe(false);
});

it("names itself among the modules holding sessions to the subject's factors", async () => {
	const seen = contract<readonly Enforcer[]>("seen-enforcers");
	const reader = defineModule({ name: "reader", replicaSafe: true, takes: [enforcers] }, (m) => [
		m.provide(seen).by((c) => c.collect(enforcers)),
	]);
	const { app } = await serve(new Set(), {}, [reader]);
	expect(app.get(seen).map((e) => e.name)).toEqual(["mfa-entry"]);
});

it("refuses to boot under required mode unless a composed kind both counts and adds a second factor", async () => {
	await expect(
		serve(new Set(), { required: true, kinds: [kind(true, false)] }),
	).rejects.toBeInstanceOf(BootRefused);
	await expect(serve(new Set(), { required: true })).resolves.toBeDefined();
	await expect(serve(new Set(), { kinds: [kind(true, false)] })).resolves.toBeDefined();
});

it("offers a session's entry to bind a factor by the credentials rule: a recent second factor, or a recent sign-in while none counts", async () => {
	const holding = new Set<string>();
	const { app, asked } = await serve(holding, { unreadable: new Set(["ivy"]) });
	stopped = Date.now();
	const now = runtime.clock.now();
	const context = (subject: string, amr: string[], extra = {}) =>
		({ subject, amr, authenticatedAt: now, provenSince: now, ...extra }) as never;
	const mayBind = app.get(secondFactors).mayBind;
	const admit = { kind: "admit" };
	const stepUp = { kind: "short", answer: { error: "step_up_required" } };
	expect(await mayBind(context("hal", ["pwd"]))).toEqual(admit);
	expect(await mayBind(context("hal", ["pwd"], { authenticatedAtUnknown: true }))).toEqual(stepUp);
	expect(await mayBind(context("hal", ["pwd"], { authenticatedAt: now - recentMs - 1 }))).toEqual(
		stepUp,
	);
	holding.add("hal");
	expect(await mayBind(context("hal", ["pwd"]))).toEqual(stepUp);
	expect(await mayBind(context("hal", ["pwd", secondFactorAmr]))).toEqual(admit);
	// mfa first, every time.
	expect(asked).toEqual(Array(5).fill("hal credentials"));
	await expect(mayBind(context("ivy", ["pwd", secondFactorAmr]))).rejects.toSatisfy(isUnavailable);
});

describe("changing credentials while the subject holds no counting factor", () => {
	/** A first-binding gate saying whether it may ask a proof; one built with nothing offers no `mayAsk`, past its type. */
	const gate = (name: string, mayAsk?: () => boolean) =>
		defineModule({ name, replicaSafe: true, takes: [] }, (m) => [
			m
				.contribute(firstBindingGates)
				.by(
					() => ({ admits: async () => true, ...(mayAsk ? { mayAsk } : {}) }) as FirstBindingGate,
				),
		]);
	const enrol = { kind: "short", requirement: "mfa", answer: { error: "mfa_enrollment_required" } };

	it("falls short on a recent sign-in alone where a gate may ask a proof, so a first binding goes through it", async () => {
		const asking = [gate("never-asks", () => false), gate("asks", () => true)];
		const { app, opened, signedIn } = await serve(new Set(), {}, asking);
		const bare = await signedIn("joy", ["pwd"]);
		expect(await opened.enterFor(bare, "credentials")).toEqual(enrol);
		// The session's own enrolment still enters, and is asked the proof there.
		const session = await opened.enter(bare);
		expect(await app.get(secondFactors).mayBind(session?.context as never)).toEqual({
			kind: "admit",
		});
		const proved = await signedIn("joy", ["pwd", "otp", secondFactorAmr]);
		expect((await opened.enterFor(proved, "credentials")).kind).toBe("entered");
	});

	it("warns at every start where a gate may ask and no composed kind both counts and adds mfa, as nothing then lifts the hold", async () => {
		const warned = async (gates: Module[], kinds?: FactorKind[]) => {
			const from = logged.lines().length;
			await serve(new Set(), kinds ? { kinds } : {}, gates);
			return logged
				.lines()
				.slice(from)
				.filter((line) => line.event.startsWith("mfa-entry."));
		};
		const stuck = {
			level: "warn",
			event: "mfa-entry.no_first_binding",
			fields: {
				reason:
					"a subject signing in without mfa and holding no counting factor can register no passkey and link no IdP: no composed kind both counts and adds mfa",
			},
		};
		const asks = gate("asks", () => true);
		expect(await warned([asks], [kind(true, false)])).toEqual([stuck]);
		expect(await warned([asks], [kind(false, true)])).toEqual([stuck]);
		expect(await warned([asks])).toEqual([]);
		expect(await warned([gate("never-asks", () => false)], [kind(true, false)])).toEqual([]);
		expect(await warned([], [kind(true, false)])).toEqual([]);
	});

	it("admits a recent sign-in as before where no gate may ask: none composed, or each saying it cannot", async () => {
		for (const gates of [[], [gate("never-asks", () => false)]]) {
			const { opened, signedIn } = await serve(new Set(), {}, gates);
			const bare = await signedIn("kit", ["pwd"]);
			expect((await opened.enterFor(bare, "credentials")).kind).toBe("entered");
		}
	});

	it("holds a recent sign-in alone where a gate's mayAsk answers anything but false, or the gate offers none, and warns where nothing lifts it", async () => {
		// Past the type: gates whose answer is not a boolean, loosely equal to false or not, and one offering no mayAsk at all.
		const answering = (name: string, said: unknown) =>
			gate(name, (() => said) as unknown as () => boolean);
		const unsure = answering("answers-nothing", undefined);
		for (const gates of [
			[unsure],
			[answering("answers-zero", 0)],
			[answering("answers-empty", "")],
			[gate("offers-none")],
			[gate("never-asks", () => false), unsure],
		]) {
			const { opened, signedIn } = await serve(new Set(), {}, gates);
			const bare = await signedIn("kit", ["pwd"]);
			expect(await opened.enterFor(bare, "credentials")).toEqual(enrol);
		}
		const from = logged.lines().length;
		await serve(new Set(), { kinds: [kind(true, false)] }, [unsure]);
		const events = logged
			.lines()
			.slice(from)
			.map((line) => line.event);
		expect(events).toContain("mfa-entry.no_first_binding");
	});

	it("is judged as before where a factor is held, or the sign-in is not recent, and asks mfa first", async () => {
		const holding = new Set(["lee"]);
		const { opened, signedIn, asked } = await serve(holding, { unreadable: new Set(["max"]) }, [
			gate("asks", () => true),
		]);
		const stepUp = { kind: "short", requirement: "mfa", answer: { error: "step_up_required" } };
		expect(await opened.enterFor(await signedIn("lee", ["pwd"]), "credentials")).toEqual(stepUp);
		const unknown = await signedIn("liz", ["pwd"], "unknown");
		expect(await opened.enterFor(unknown, "credentials")).toEqual(stepUp);
		expect(asked).toEqual(["lee credentials", "liz credentials"]);
		const unread = await signedIn("max", ["pwd"]);
		await expect(opened.enterFor(unread, "credentials")).rejects.toSatisfy(isUnavailable);
	});
});
