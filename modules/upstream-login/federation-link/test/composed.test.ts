import { auditStandIn } from "@mod/audit/testing";
import cookiesModule from "@mod/cookies/module";
import { csrfStandIn } from "@mod/csrf/testing";
import http from "@mod/http/module";
import { httpConfig, testRequest } from "@mod/http/testing";
import httpServer from "@mod/http-server/module";
import { assemble, contract, defineModule, kernelConfig } from "@mod/kernel";
import { quietRuntime } from "@mod/kernel/testing";
import loginGates from "@mod/login-gates/module";
import { proofSteps } from "@mod/mfa";
import mfaModule from "@mod/mfa/module";
import { mfaConfig } from "@mod/mfa/testing";
import mfaEntry from "@mod/mfa-entry/module";
import { firstBindingGates } from "@mod/mfa-extensions";
import mfaStore from "@mod/mfa-store/module";
import { rateLimitStandIn } from "@mod/rate-limit/testing";
import sealModule from "@mod/seal/module";
import { sealConfig } from "@mod/seal/testing";
import { sessions } from "@mod/session";
import { openedOf, sessionStandIn } from "@mod/session/testing";
import sessionRequirements from "@mod/session-requirements/module";
import { simulatedStore } from "@mod/store/testing";
import { subjectRevocationStandIn } from "@mod/subject-revocation/testing";
import { handoff } from "@mod/upstream-handoff";
import { type UpstreamContinuation, upstreamContinuations } from "@mod/upstreams";
import { users } from "@mod/users";
import { afterEach, expect, it } from "vitest";
import linkModule from "../src/module.ts";

const runtime = quietRuntime();
let stop = async () => {};
afterEach(() => stop());

/** The continuations composed, the link among them. */
const found = contract<readonly UpstreamContinuation[]>("found-continuations");
const collector = defineModule(
	{ name: "collector", replicaSafe: true, takes: [upstreamContinuations] },
	(m) => [m.provide(found).by((c) => c.collect(upstreamContinuations))],
);
/** What the link is built over and a start never asks. */
const unasked = defineModule({ name: "unasked", replicaSafe: true, takes: [] }, (m) => [
	m.provide(users).by(() => ({}) as never),
	m.provide(handoff).by(() => ({}) as never),
]);
/** A step that proves factors, as a login flow contributes one: mfa boots with none otherwise. */
const step = defineModule({ name: "step", replicaSafe: true, takes: [] }, (m) => [
	m.contribute(proofSteps).by(() => ({ name: "step" })),
]);
/** A first-binding gate that may ask a proof of anyone, as a binding proof composed says. */
const asking = defineModule({ name: "asking", replicaSafe: true, takes: [] }, (m) => [
	m.contribute(firstBindingGates).by(() => ({ admits: async () => true, mayAsk: () => true })),
]);

it("answers a start from a session whose subject holds no counting factor, on a recent sign-in where a first-binding gate may ask, 403 with mfa-entry's answer, the requirement and the step-up page", async () => {
	const app = await assemble({
		modules: [
			http,
			httpServer,
			csrfStandIn,
			cookiesModule,
			sessionStandIn,
			sessionRequirements,
			subjectRevocationStandIn,
			rateLimitStandIn,
			simulatedStore().module,
			auditStandIn().module,
			sealModule,
			loginGates,
			mfaStore,
			mfaModule,
			mfaEntry,
			step,
			asking,
			unasked,
			collector,
			linkModule,
		],
		config: {
			...kernelConfig(),
			...httpConfig({ "public-origin": "https://as.example", "trusted-proxies": ["127.0.0.1"] }),
			...sealConfig(),
			...mfaConfig(),
			"federation-link": { "step-up-page": "https://as.example/raise" },
		},
		runtime,
	});
	await app.start();
	stop = () => app.stop(1000);
	const now = runtime.clock.now();
	const facts = { subject: "ada", amr: ["pwd"], authenticatedAt: now, provenSince: now };
	const { cookies } = openedOf(await app.get(sessions).open(testRequest(), facts));
	const cookie = cookies.map((c) => c.split(";")[0]).join("; ");
	const [link] = app.get(found);
	const begun = await link?.begin(
		testRequest({
			path: "/session/oauth/federation/corp",
			query: new Map([["link", ["1"]]]),
			headers: new Map([
				["cookie", cookie],
				["origin", "https://as.example"],
				["sec-fetch-site", "same-origin"],
			]),
		}),
		"corp",
	);
	// Refused, keeping nothing: no link begins.
	expect(begun).not.toHaveProperty("kept");
	const { answer } = begun as { answer: { status: number; body: { json: { page: string } } } };
	const { page, ...rest } = answer.body.json;
	// mfa-entry's answer alone, with no transaction, then the requirement and the page.
	expect([answer.status, rest]).toEqual([
		403,
		{ error: "mfa_enrollment_required", requirement: "mfa" },
	]);
	const sent = new URL(page);
	expect(`${sent.origin}${sent.pathname}`).toBe("https://as.example/raise");
	expect([...sent.searchParams]).toEqual([
		["requirement", "mfa"],
		["redirect_to", "https://as.example/session/oauth/federation/corp?link=1"],
	]);
});
