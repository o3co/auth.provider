import { randomBytes } from "node:crypto";
import { auditStandIn } from "@mod/audit/testing";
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
} from "@mod/kernel";
import { quietRuntime, recordingLog, takesUnused } from "@mod/kernel/testing";
import gatesModule from "@mod/login-gates/module";
import { factorStore, proofSteps, type StoredFactors } from "@mod/mfa";
import mfaModule from "@mod/mfa/module";
import { mfaConfig, updatingAsOne } from "@mod/mfa/testing";
import { factorBinding } from "@mod/mfa-binding";
import mfaEntry from "@mod/mfa-entry/module";
import { factorKinds, firstBindingGates } from "@mod/mfa-extensions";
import { memoryRecords } from "@mod/records/testing";
import sealModule from "@mod/seal/module";
import { sealConfig } from "@mod/seal/testing";
import { sessions } from "@mod/session";
import { openedOf, sessionStandIn } from "@mod/session/testing";
import sessionRequirements from "@mod/session-requirements/module";
import { subjectRevocationStandIn } from "@mod/subject-revocation/testing";
import { afterEach, expect, it } from "vitest";
import { bindingProof, bindingProofs } from "../src/contract.ts";
import bindingProofModule from "../src/module.ts";

let shift = 0;
const logged = recordingLog();
const runtime = quietRuntime({ clock: { now: () => Date.now() + shift }, log: logged.log });
let stop = async () => {};
afterEach(async () => {
	await stop();
	shift = 0;
	contact.limited = false;
	contact.refused = false;
	contact.from.length = 0;
});

/** Counting kinds whose proof is their secret: two, so a pass is seen to begin only its own kind. */
const counting = (kind: string) =>
	defineModule({ name: `kind-${kind}`, replicaSafe: true, takes: [] }, (m) => [
		m.contribute(factorKinds).by(() => ({
			kind,
			amr: ["otp"],
			addsSecondFactor: true,
			guessable: true,
			counts: true,
			enroll: async () => ({ secret: "c", show: {} }),
			verify: async (secret, _state, proof) =>
				proof === secret ? { kind: "valid" as const, state: null } : { kind: "invalid" as const },
		})),
	]);
const step = defineModule({ name: "step", replicaSafe: true, takes: [] }, (m) => [
	m.contribute(proofSteps).by(() => ({ name: "step" })),
]);

/** What the proof last kept, and how it answers: not available to `nobody`. */
const contact = { kept: "", limited: false, refused: false, from: [] as unknown[] };
const owning = defineModule({ name: "proof-contact", replicaSafe: false, takes: [] }, (m) => [
	m.contribute(bindingProofs).by(() => ({
		name: "contact",
		available: async (subject, from) => {
			contact.from.push(from);
			return subject !== "nobody";
		},
		send: async (_subject, _until, from) => {
			contact.from.push(from);
			if (contact.limited) return { kind: "limited" as const };
			if (contact.refused) return { kind: "refused" as const };
			contact.kept = randomBytes(6).toString("hex");
			return { kind: "sent" as const, show: { masked: "k***" }, kept: contact.kept };
		},
		check: async (_subject, kept, answer) => answer === kept,
	})),
]);

/** What each composed first-binding gate says of asking anyone, read the way a judgement with no subject reads it. */
const gatesSay = contract<readonly (boolean | undefined)[]>("test.gates-say");
const reading = defineModule(
	{ name: "gates-reader", replicaSafe: true, takes: [firstBindingGates] },
	(m) => [
		m
			.provide(gatesSay)
			.by(async (c) => (await c.collect(firstBindingGates)).map((gate) => gate.mayAsk?.())),
	],
);
async function serve(mode?: "never" | "when-available" | "always", proofs = [owning]) {
	const stand = memoryRecords<StoredFactors>(() => runtime.clock.now(), { shards: 1, perShard: 1 });
	const store = defineModule({ name: "factor-store", replicaSafe: false, takes: [] }, (m) => [
		m.provide(factorStore).by(() => ({
			save: (key, record) => stand.records.create(key, record, "endless"),
			read: stand.records.read,
			update: stand.records.change,
			scan: stand.records.scan,
			updateAsOne: updatingAsOne(stand.records),
		})),
	]);
	const input = {
		modules: [
			http,
			httpServer,
			auditStandIn().module,
			sessionStandIn,
			sessionRequirements,
			subjectRevocationStandIn,
			store,
			sealModule,
			gatesModule,
			mfaModule,
			mfaEntry,
			step,
			counting("code"),
			counting("key"),
			...proofs,
			bindingProofModule,
			reading,
		],
		config: {
			...kernelConfig(),
			...httpConfig({ "public-origin": "https://as.example" }),
			...sealConfig(),
			...mfaConfig(),
			...(mode ? { "mfa-binding-proof": { mode } } : {}),
		},
		runtime,
	};
	const app = await assemble(input);
	stop = () => app.stop(1000);
	const asking = app.get(bindingProof);
	const says = app.get(gatesSay);
	const decided = app.get(factorBinding);
	const inAMinute = () => runtime.clock.now() + 60_000;
	/** A pass for the subject, bound to a transaction and kind; a proof that gives none fails the test. */
	const passOf = async (subject: string, bound = { transaction: "t", kind: "code" }) => {
		const sent = await asking.challenge(subject, inAMinute());
		if (sent.kind !== "sent") throw new Error(sent.kind);
		const pass = await asking.prove(subject, contact.kept, sent.sealed, bound);
		if (pass === undefined) throw new Error("no pass");
		return pass;
	};
	/** Binds a code factor for the subject through mfa, the pass given. */
	const bindCode = async (subject: string, passed?: string) => {
		const begun = await decided.begin(subject, "code", passed, "t");
		if (begun.kind !== "begun") throw new Error(begun.kind);
		const proved = await decided.provePending(subject, begun.pending, "c");
		if (proved.kind !== "valid") throw new Error(proved.kind);
		return decided.bind(subject, begun.pending, proved.state);
	};
	return { input, asking, decided, says, passOf, bindCode, inAMinute, sessions: app.get(sessions) };
}

it("takes all it names, whatever the mode", async () => {
	for (const mode of ["never", "when-available", "always"] as const) {
		// Its own entry alone: another module's takes this composition leaves unused are its owner's to check.
		expect((await takesUnused((await serve(mode)).input))["mfa-binding-proof"]).toBeUndefined();
		await stop();
	}
});

it("asks the available proof of a subject holding no counting factor, and nothing of one it is not available to or one holding a factor", async () => {
	const { asking, passOf, bindCode } = await serve();
	expect(await asking.asks("ann")).toBe("proof");
	expect(await asking.asks("nobody")).toBe("nothing");
	expect((await bindCode("ann", await passOf("ann"))).kind).toBe("bound");
	expect(await asking.asks("ann")).toBe("nothing");
});

it("sends the proof's challenge sealed, and answers none, limited, or refused with the proof's name", async () => {
	const { asking, inAMinute } = await serve();
	const sent = await asking.challenge("ann", inAMinute());
	if (sent.kind !== "sent") throw new Error(sent.kind);
	expect([sent.proof, sent.show, sent.sealed.includes(contact.kept)]).toEqual([
		"contact",
		{ masked: "k***" },
		false,
	]);
	expect(await asking.challenge("nobody", inAMinute())).toEqual({ kind: "none" });
	contact.limited = true;
	expect(await asking.challenge("cid", inAMinute())).toEqual({ kind: "limited" });
	contact.limited = false;
	contact.refused = true;
	expect(await asking.challenge("cid", inAMinute())).toEqual({ kind: "refused", proof: "contact" });
});

it("gives a pass for the right answer to the sealed challenge, in time, and is unavailable on a challenge that will not open", async () => {
	const { asking, inAMinute } = await serve();
	const sent = await asking.challenge("ann", inAMinute());
	if (sent.kind !== "sent") throw new Error(sent.kind);
	const bound = { transaction: "t", kind: "code" };
	expect(await asking.prove("ann", "wrong", sent.sealed, bound)).toBeUndefined();
	// The challenge is kept by mfa-flows for its own subject: one that will not open is a fault.
	for (const [subject, sealed] of [
		["bob", sent.sealed],
		["ann", "forged"],
	] as const) {
		await expect(asking.prove(subject, contact.kept, sealed, bound)).rejects.toSatisfy(
			isUnavailable,
		);
	}
	const passed = await asking.prove("ann", contact.kept, sent.sealed, bound);
	expect([typeof passed, passed?.includes(contact.kept)]).toEqual(["string", false]);
	shift += 61_000;
	expect(await asking.prove("ann", contact.kept, sent.sealed, bound)).toBeUndefined();
});

it("lets mfa begin a first binding only with the subject's pass, for the transaction and kind it names, in time", async () => {
	const { decided, passOf } = await serve();
	const required = { kind: "binding-proof-required" };
	const [ann, bob] = [await passOf("ann"), await passOf("bob")];
	expect(await decided.begin("ann", "code", undefined, "t")).toEqual(required);
	expect(await decided.begin("ann", "code", ann, "other"), "another transaction").toEqual(required);
	expect(await decided.begin("ann", "key", ann, "t"), "another kind").toEqual(required);
	for (const passed of [bob, "forged"]) {
		await expect(decided.begin("ann", "code", passed, "t")).rejects.toSatisfy(isUnavailable);
	}
	expect((await decided.begin("ann", "code", ann, "t")).kind).toBe("begun");
	expect((await decided.begin("nobody", "code")).kind).toBe("begun");
	expect((await decided.begin("bob", "code", bob, "t")).kind, "in time").toBe("begun");
	shift += 61_000;
	expect(await decided.begin("bob", "code", bob, "t"), "past its end").toEqual(required);
});

it("warns at every start where it asks nothing, under never or with no proof composed, and not by default", async () => {
	const warned = async (mode?: "never") => {
		const from = logged.lines().length;
		await serve(mode);
		return logged
			.lines()
			.slice(from)
			.filter((line) => line.event.startsWith("mfa-binding-proof."));
	};
	expect(await warned("never")).toEqual([
		{
			level: "warn",
			event: "mfa-binding-proof.never_asked",
			fields: {
				reason: "a first counting factor, passkey or IdP link is added with no binding proof asked",
			},
		},
	]);
	await stop();
	expect(await warned()).toEqual([]);
	await stop();
	const from = logged.lines().length;
	await serve(undefined, []);
	expect(logged.lines().slice(from)).toContainEqual({
		level: "warn",
		event: "mfa-binding-proof.none_available",
		fields: {
			reason:
				"no binding proof is composed, so a first counting factor, passkey or IdP link is added with none asked",
		},
	});
});

it("asks nothing under never, and the first contributed under always", async () => {
	const never = await serve("never");
	expect(await never.asking.asks("ann")).toBe("nothing");
	expect((await never.decided.begin("ann", "code")).kind).toBe("begun");
	await stop();
	const always = await serve("always");
	expect(await always.asking.asks("nobody")).toBe("proof");
});

it("tells mfa-entry it may ask anyone unless the mode is never or no proof is composed, whatever a subject's address", async () => {
	for (const [mode, proofs, may] of [
		[undefined, [owning], true],
		["always", [owning], true],
		["when-available", [], false],
		["never", [owning], false],
	] as const) {
		const { says } = await serve(mode, [...proofs]);
		expect(says, String(mode)).toEqual([may]);
		await stop();
	}
});

it("refuses to boot under always with no proof composed, naming the proofs", async () => {
	const refused = await serve("always", []).then(
		() => undefined,
		(error: unknown) => error,
	);
	expect(refused).toBeInstanceOf(BootRefused);
	expect((refused as BootRefused).refusals.map((r) => r.where)).toEqual([
		"mfa-binding-proof.proofs",
	]);
});

it("passes where an ask came from to the proof unread", async () => {
	const { asking, decided, inAMinute } = await serve();
	const login = { kind: "login", email: "ann@example.invalid" } as const;
	const session = { kind: "session", handle: "h1" } as const;
	await asking.asks("ann", session); // available
	await asking.challenge("ann", inAMinute(), login); // available, then send
	await decided.begin("ann", "code", undefined, "t", login); // the gate's available
	expect(contact.from).toEqual([session, login, login, login]);
});

it("holds the sessions it composes to mfa's entry requirement: a subject holding a factor changes credentials only after proving one", async () => {
	const { passOf, bindCode, sessions: open } = await serve();
	expect((await bindCode("ann", await passOf("ann"))).kind).toBe("bound");
	const facts = {
		subject: "ann",
		amr: ["pwd"],
		authenticatedAt: runtime.clock.now(),
		provenSince: runtime.clock.now(),
	};
	const { cookies } = openedOf(await open.open(testRequest(), facts));
	const cookie = cookies.map((c) => c.split(";")[0]).join("; ");
	const request = testRequest({
		headers: new Map([["cookie", cookie]]),
		source: { scheme: "https" },
	});
	expect(await open.enterFor(request, "credentials")).toMatchObject({
		kind: "short",
		requirement: "mfa",
		answer: { error: "step_up_required" },
	});
});

it("asks for a proof when one is available, when the operator sets no mode", () => {
	expect(bindingProofModule.section?.parse({})).toEqual({ mode: "when-available" });
});
