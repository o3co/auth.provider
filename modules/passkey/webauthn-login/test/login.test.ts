import { acrEntries } from "@mod/acr";
import acrModule from "@mod/acr/module";
import { acrConfig } from "@mod/acr/testing";
import { auditStandIn } from "@mod/audit/testing";
import { clientAllowance } from "@mod/client-allowance";
import clientAllowanceModule from "@mod/client-allowance/module";
import { allowancesFor } from "@mod/client-allowance/testing";
import clientsModule from "@mod/clients/module";
import { clientsConfig, confidentialClient, publicClient } from "@mod/clients/testing";
import { listening } from "@mod/http";
import http from "@mod/http/module";
import { httpConfig } from "@mod/http/testing";
import httpServer from "@mod/http-server/module";
import { metadata } from "@mod/issuer";
import issuerModule from "@mod/issuer/module";
import { issuerConfig } from "@mod/issuer/testing";
import {
	assemble,
	defineModule,
	isUnavailable,
	kernelConfig,
	type Log,
	type Module,
	Unavailable,
} from "@mod/kernel";
import { quietRuntime, recordingLog, takesUnused } from "@mod/kernel/testing";
import { amrSources } from "@mod/login-gates";
import loginGatesModule from "@mod/login-gates/module";
import { type Passkeys, passkeys } from "@mod/passkeys";
import rateLimitModule from "@mod/rate-limit/module";
import { type Beginning, lineage } from "@mod/refresh";
import secretHashModule from "@mod/secret-hash/module";
import { sessionStandIn } from "@mod/session/testing";
import { simulatedStore } from "@mod/store/testing";
import { subjectRevocation } from "@mod/subject-revocation";
import { laggingRevocation, subjectRevocationStandIn } from "@mod/subject-revocation/testing";
import { grantCaller, grantCalls } from "@mod/token-endpoint/testing";
import { type IssuanceRequest, issuancePolicies, subjectChecks, tokens } from "@mod/tokens";
import { tokensStandIn } from "@mod/tokens/testing";
import { type BySubject, users } from "@mod/users";
import { afterEach, describe, expect, it } from "vitest";
import {
	type PasskeyEvidence,
	passkeyAmr,
	passkeyEvidence,
	webauthnGrantType,
} from "../src/contract.ts";
import { type LoginParts, passkeyGrant } from "../src/grant/grant.ts";
import login from "../src/module.ts";
import { section as loginSection } from "../src/section.ts";

const origin = "https://as.example";
const start = 1_800_000_000_000;
let now = start;
const runtime = quietRuntime({ clock: { now: () => now } });
let stop = async () => {};
afterEach(async () => {
	await stop();
	now = start;
});

type Asserted = Awaited<ReturnType<Passkeys["assert"]>>;
const asserted = (challengedAt: number, userVerified = true, backupEligible = false): Asserted => ({
	kind: "asserted",
	subject: "alice",
	challengedAt,
	userVerified,
	backupEligible,
	challenge: "c".repeat(43),
	credentialId: "Y3JlZA",
});
const options = { challenge: "c".repeat(43), rpId: "rp.example", userVerification: "preferred" };

type Refusal = Extract<Asserted, { kind: "refused" }>["reason"];
/** Every refusal of `passkeys`, with the kind the audit records; the type refuses a list that leaves one out. */
const recordedAs = {
	malformed: "assertion_malformed",
	challenge: "challenge_invalid",
	origin: "origin_not_allowed",
	"top-origin": "top_origin_not_allowed",
	rp: "rp_mismatch",
	algorithm: "algorithm_not_allowed",
	signature: "signature_invalid",
	"sign-count": "sign_count_not_increased",
	"user-handle": "user_handle_mismatch",
	"user-verification": "user_verification_missing",
	"backup-eligibility": "backup_eligibility_changed",
	"unknown-credential": "credential_unknown",
	"no-user-handle": "user_handle_missing",
	raced: "sign_count_raced",
} satisfies Record<Refusal, string>;

async function serve(
	section: Record<string, unknown> = {},
	extra: Module[] = [],
	revocation: Module = subjectRevocationStandIn,
	config: Record<string, unknown> = {},
	log: Log = runtime.log,
) {
	const seen: unknown[] = [];
	const requesters: { asked: unknown[]; redeemed: unknown[] } = {
		asked: [],
		redeemed: [],
	};
	const begun: Beginning[] = [];
	const recorded = auditStandIn();
	const state = {
		answer: asserted(now - 5000),
		down: false,
		family: "fam.secret" as string | undefined,
		user: { kind: "user", user: { subject: "alice", attributes: {} } } as BySubject,
		asked: [] as string[],
	};
	const standIns = defineModule({ name: "stand-ins", replicaSafe: false, takes: [] }, (m) => [
		m.provide(passkeys).by(() => ({
			challenge: async (requester) => {
				requesters.asked.push(requester);
				if (state.down) throw new Unavailable("passkeys");
				return { options };
			},
			assert: async (response, requester) => {
				seen.push(response);
				requesters.redeemed.push(requester);
				if (state.down) throw new Unavailable("passkeys");
				return state.answer;
			},
		})),
		m.provide(users).by(
			() =>
				({
					bySubject: async (subject: string) => {
						state.asked.push(subject);
						return state.user;
					},
				}) as never,
		),
		m.provide(lineage).by(() => ({
			of: async () => ({ kind: "none" }),
			adopt: async () => "ended",
			start: async (beginning) => {
				if (!clientAllowance.allowsGrant(beginning.client, "refresh_token")) return undefined;
				begun.push(beginning);
				return state.family;
			},
		})),
	]);
	const allowed = (grants: string[]) =>
		allowancesFor({ grants, scopes: ["read", "write"], "default-scopes": ["read"] });
	const input = {
		modules: [
			http,
			httpServer,
			clientsModule,
			secretHashModule,
			issuerModule,
			tokensStandIn(),
			grantCaller,
			clientAllowanceModule,
			revocation,
			rateLimitModule,
			recorded.module,
			simulatedStore().module,
			standIns,
			login,
			...extra,
		],
		config: {
			...kernelConfig(),
			...httpConfig({ "public-origin": origin }),
			...issuerConfig({ url: origin }),
			...clientsConfig([
				confidentialClient({
					id: "app",
					sections: allowed([webauthnGrantType, "refresh_token"]),
				}),
				publicClient({
					id: "pub",
					sections: allowed([webauthnGrantType, "refresh_token"]),
				}),
				confidentialClient({
					id: "bare",
					sections: allowancesFor({
						grants: [webauthnGrantType],
						scopes: ["read"],
						"default-scopes": [],
					}),
				}),
			]),
			"webauthn-login": section,
			...config,
		},
		runtime: { ...runtime, log },
	};
	const app = await assemble(input);
	await app.start();
	stop = () => app.stop(1000);
	const call = (params: Record<string, unknown>, as = "app", confirmation?: string) =>
		app
			.get(grantCalls)
			.call(
				webauthnGrantType,
				as,
				{ grant_type: webauthnGrantType, ...params },
				confirmation ? { binding: { member: "jkt", confirmation, tokenType: "DPoP" } } : {},
			);
	const base = `http://127.0.0.1:${app.get(listening).port()}`;
	const ask = (init: RequestInit = asApp) =>
		fetch(`${base}/oauth/webauthn/authentication/options`, { method: "POST", ...init });
	return { app, input, state, seen, requesters, begun, events: recorded.events, call, ask };
}

/** A subject check comparing a token's standing time with its subject's boundary, as subject-tokens does. */
const standingChecked = defineModule(
	{ name: "standing-check", replicaSafe: false, takes: [subjectRevocation] },
	(m) => [
		m.contribute(subjectChecks).by(async (c) => {
			const revocation = await c.get(subjectRevocation);
			return {
				holds: async (token) =>
					(await revocation.check(token.subject, token.standingAt)) === "valid"
						? "holds"
						: "revoked",
			};
		}),
	],
);

const assertion = { id: "cred", response: { userHandle: "h" } };
const asApp = { headers: { "content-type": "application/json" }, body: '{"client_id":"app"}' };

it("takes all it names", async () => {
	const s = await serve();
	// Its own entry alone: another module's takes this composition leaves unused are its owner's to check.
	expect((await takesUnused(s.input))["webauthn-login"]).toBeUndefined();
});

describe("the passkey grant", () => {
	it("issues the client's access token for an asserted passkey, with amr pop and the challenge's time, and starts its family with the same", async () => {
		const s = await serve();
		const outcome = await s.call({ assertion, scope: "read write" });
		expect(outcome).toEqual({
			kind: "issued",
			body: {
				access_token: expect.any(String),
				token_type: "Bearer",
				expires_in: expect.any(Number),
				refresh_token: "fam.secret",
				scope: "read write",
			},
		});
		expect(s.seen).toEqual([assertion]);
		expect(s.requesters.redeemed).toEqual([{ by: "webauthn-login", id: "app" }]);
		if (outcome.kind !== "issued") expect.unreachable("the passkey is asserted");
		const check = await s.app.get(tokens).verifyAccess(String(outcome.body.access_token));
		if (check.kind !== "valid") expect.unreachable("the access token verifies");
		expect(check.grant).toMatchObject({
			subject: "alice",
			issuedTo: "app",
			audience: [origin],
			scope: ["read", "write"],
			amr: ["pop"],
			authenticatedAt: now - 5000,
		});
		const family = { scope: ["read", "write"], audience: [origin], authenticatedAt: now - 5000 };
		expect(s.begun).toMatchObject([{ subject: "alice", amr: ["pop"], ...family }]);
		expect(s.begun[0]?.client.id).toBe("app");
		const expiresAt = now + Number(outcome.body.expires_in) * 1000;
		expect(s.begun[0]?.access).toEqual({ id: check.id, expiresAt });
	});

	it("gives amr pop alone, whether or not the user was verified or the passkey is backup eligible", async () => {
		expect(passkeyAmr).toEqual(["pop"]);
		const s = await serve();
		for (const [userVerified, backupEligible] of [
			[true, false],
			[false, false],
			[true, true],
		]) {
			s.state.answer = asserted(now - 5000, userVerified, backupEligible);
			const outcome = await s.call({ assertion });
			const body = outcome.kind === "issued" ? outcome.body : {};
			const check = await s.app.get(tokens).verifyAccess(String(body.access_token));
			const label = `${userVerified} ${backupEligible}`;
			expect(check.kind === "valid" && check.grant.amr, label).toEqual(["pop"]);
			expect(s.begun.at(-1)?.amr, label).toEqual(["pop"]);
		}
	});

	it("takes a JSON body only", () => {
		expect(webauthnGrantType).toBe("urn:o3co:oauth:grant-type:webauthn");
		expect(passkeyGrant({} as LoginParts).bodies).toEqual(["json"]);
	});

	it("answers no scope member when it issues no scope", async () => {
		const s = await serve();
		const outcome = await s.call({ assertion }, "bare");
		expect(outcome.kind === "issued" && "scope" in outcome.body).toBe(false);
	});

	it("answers no refresh token when the family does not start", async () => {
		const s = await serve();
		s.state.family = undefined;
		const outcome = await s.call({ assertion });
		expect(outcome.kind === "issued" && outcome.body).toMatchObject({ scope: "read" });
		expect(outcome.kind === "issued" && "refresh_token" in outcome.body).toBe(false);
	});

	it("binds the access token and the family to the request's binding", async () => {
		const s = await serve();
		const outcome = await s.call({ assertion }, "pub", "thumb");
		expect(outcome.kind === "issued" && outcome.body.token_type).toBe("DPoP");
		expect(s.begun[0]?.binding).toEqual({
			member: "jkt",
			confirmation: "thumb",
			tokenType: "DPoP",
		});
	});

	it("answers every refusal of the passkeys and the revocation alike, recording only the kind", async () => {
		const s = await serve();
		const refusal = (reason: string) => ({
			kind: "passkey.login.refused",
			attributes: { client: "app", reason },
			at: now,
		});
		const answers = new Set<string>();
		for (const [reason, kind] of Object.entries(recordedAs) as [Refusal, string][]) {
			s.state.answer = { kind: "refused", reason };
			answers.add(JSON.stringify(await s.call({ assertion })));
			expect(s.events.at(-1), reason).toEqual(refusal(kind));
		}
		await s.app.get(subjectRevocation).revoke("alice");
		s.state.answer = asserted(now - 5000);
		answers.add(JSON.stringify(await s.call({ assertion })));
		expect(s.events.at(-1)).toEqual(refusal("authentication_revoked"));
		expect([...answers].map((answer) => JSON.parse(answer))).toEqual([
			{ kind: "error", error: "invalid_grant", description: "passkey assertion not accepted" },
		]);
		expect(s.events).toHaveLength(Object.keys(recordedAs).length + 1);
		expect(s.begun).toEqual([]);
	});

	it("asks users for the passkey's holder after the revocation boundary, and issues for a user", async () => {
		const s = await serve();
		expect((await s.call({ assertion })).kind).toBe("issued");
		expect(s.state.asked).toEqual(["alice"]);
		await s.app.get(subjectRevocation).revoke("alice");
		expect(await s.call({ assertion })).toMatchObject({ error: "invalid_grant" });
		expect(s.state.asked).toEqual(["alice"]);
	});

	it("refuses a subject users does not know with the same answer, recording the kind and starting no family", async () => {
		const s = await serve();
		s.state.answer = { kind: "refused", reason: "signature" };
		const other = await s.call({ assertion });
		s.state.answer = asserted(now - 5000);
		s.state.user = { kind: "none" };
		expect(await s.call({ assertion })).toEqual(other);
		expect(s.events.at(-1)).toEqual({
			kind: "passkey.login.refused",
			attributes: { client: "app", reason: "unknown_user" },
			at: now,
		});
		expect(s.begun).toEqual([]);
	});

	it("refuses any answer of users but a user, as a subject it does not know", async () => {
		const s = await serve();
		s.state.answer = { kind: "refused", reason: "signature" };
		const other = await s.call({ assertion });
		s.state.answer = asserted(now - 5000);
		s.state.user = { kind: "suspended" } as never;
		expect(await s.call({ assertion })).toEqual(other);
		expect(s.events.at(-1)).toEqual({
			kind: "passkey.login.refused",
			attributes: { client: "app", reason: "unknown_user" },
			at: now,
		});
		expect(s.begun).toEqual([]);
	});

	it("is unavailable when users cannot answer for the subject, never a refusal, issuing nothing", async () => {
		const s = await serve();
		s.state.user = { kind: "unanswerable" };
		await expect(s.call({ assertion })).rejects.toSatisfy(isUnavailable);
		expect(s.events).toEqual([]);
		expect(s.begun).toEqual([]);
	});

	it("answers a scope beyond the allowance before asking users", async () => {
		const s = await serve();
		s.state.user = { kind: "none" };
		expect(await s.call({ assertion, scope: "admin" })).toMatchObject({ error: "invalid_scope" });
		expect(s.state.asked).toEqual([]);
	});

	it("issues through the issuance policies without a session, starting no family when they refuse", async () => {
		const asked: IssuanceRequest[] = [];
		const refusing = defineModule({ name: "refusing", replicaSafe: false, takes: [] }, (m) => [
			m.contribute(issuancePolicies).by(() => ({
				name: "test-policy",
				judge: async (request) => {
					asked.push(request);
					return { kind: "refused", reason: "test_reason", description: "refused here" };
				},
			})),
		]);
		const s = await serve({}, [refusing]);
		const outcome = await s.call({ assertion });
		expect(outcome).toEqual({ kind: "error", error: "invalid_grant", description: "refused here" });
		expect(asked.map(({ grantType, session }) => [grantType, session])).toEqual([
			[webauthnGrantType, undefined],
		]);
		expect(s.begun).toEqual([]);
	});

	it("refuses a challenge made far ahead of the clock as invalid_grant, starting no family", async () => {
		const s = await serve();
		s.state.answer = asserted(now + 300_001);
		expect(await s.call({ assertion })).toMatchObject({ kind: "error", error: "invalid_grant" });
		expect(s.begun).toEqual([]);
	});

	it("asks for an assertion, and refuses one that is no object before the passkeys see it", async () => {
		const s = await serve();
		expect(await s.call({})).toMatchObject({ kind: "error", error: "invalid_request" });
		for (const sent of ["text", ["a"], null, 7]) {
			expect(await s.call({ assertion: sent })).toMatchObject({
				kind: "error",
				error: "invalid_grant",
			});
		}
		expect(s.seen).toEqual([]);
	});

	it("refuses a scope beyond the client's allowance with invalid_scope, after the passkeys judged the assertion", async () => {
		const s = await serve();
		expect(await s.call({ assertion, scope: "admin" })).toMatchObject({
			kind: "error",
			error: "invalid_scope",
		});
		expect(s.seen).toEqual([assertion]);
		expect(s.begun).toEqual([]);
	});

	it("refuses a subject revoked after the challenge was made", async () => {
		const s = await serve();
		await s.app.get(subjectRevocation).revoke("alice");
		expect(await s.call({ assertion })).toMatchObject({ kind: "error", error: "invalid_grant" });
	});

	it("issues on a stale read of its subject's boundary a token the next verification refuses, as it stands from its challenge [guarantee-4-a]", async () => {
		const lagging = laggingRevocation();
		const s = await serve({}, [standingChecked], lagging.module);
		lagging.lag();
		await s.app.get(subjectRevocation).revoke("alice");
		// Issued in a later second than the boundary, its challenge made before it.
		now += 1500;
		const outcome = await s.call({ assertion });
		if (outcome.kind !== "issued") expect.unreachable("the stale read lets it through");
		lagging.catchUp();
		expect(await s.app.get(tokens).verifyAccess(String(outcome.body.access_token))).toEqual({
			kind: "invalid",
			reason: "revoked",
		});
	});

	it("answers a scope beyond the allowance before the revocation boundary", async () => {
		const s = await serve();
		await s.app.get(subjectRevocation).revoke("alice");
		expect(await s.call({ assertion, scope: "admin" })).toMatchObject({ error: "invalid_scope" });
		expect(s.events).toEqual([]);
	});

	it("issues for a challenge made after the revocation", async () => {
		const s = await serve();
		await s.app.get(subjectRevocation).revoke("alice");
		// A challenge made 2 s after the revocation, answered 1 s later.
		s.state.answer = asserted(now + 2000);
		now += 3000;
		expect((await s.call({ assertion })).kind).toBe("issued");
	});

	it("is unavailable when the passkeys cannot tell, never a refusal", async () => {
		const s = await serve();
		s.state.down = true;
		await expect(s.call({ assertion })).rejects.toSatisfy(isUnavailable);
	});
});

describe("evidence beside the assertion", () => {
	type Verdict = Awaited<ReturnType<PasskeyEvidence["judge"]>>;
	/** Evidence of `member` that answers `verdict`, and what it was asked with. */
	const evidence = (verdict: () => Verdict, member = "proof", adds = ["hwk"]) => {
		const asked: Parameters<PasskeyEvidence["judge"]>[] = [];
		const module = defineModule(
			{ name: `evidence-${member}`, replicaSafe: false, takes: [] },
			(m) => [
				m.contribute(passkeyEvidence).by(() => ({
					member,
					adds,
					judge: async (...input) => {
						asked.push(input);
						return verdict();
					},
				})),
			],
		);
		return { asked, module };
	};
	const adding =
		(...amr: string[]) =>
		() =>
			({ kind: "adds", amr }) as const;
	/** An issuance policy that allows all, and what it was asked: nothing is issued unasked. */
	const issuing = () => {
		const asked: IssuanceRequest[] = [];
		const module = defineModule({ name: "watching", replicaSafe: false, takes: [] }, (m) => [
			m.contribute(issuancePolicies).by(() => ({
				name: "test-policy",
				judge: async (request) => {
					asked.push(request);
					return { kind: "allowed" };
				},
			})),
		]);
		return { asked, module };
	};
	const amrOf = async (
		s: Awaited<ReturnType<typeof serve>>,
		outcome: Awaited<ReturnType<typeof s.call>>,
	) => {
		if (outcome.kind !== "issued") expect.unreachable("the passkey is asserted");
		const check = await s.app.get(tokens).verifyAccess(String(outcome.body.access_token));
		return check.kind === "valid" ? check.grant.amr : check.reason;
	};

	it("adds its amr to pop, and starts no family though the client is allowed one", async () => {
		const e = evidence(adding("hwk"));
		const s = await serve({}, [e.module]);
		const outcome = await s.call({ assertion, proof: "p" });
		expect(await amrOf(s, outcome)).toEqual(["pop", "hwk"]);
		expect(outcome.kind === "issued" && "refresh_token" in outcome.body).toBe(false);
		expect(s.begun).toEqual([]);
	});

	it("is asked with the member as sent, the assertion's facts, and the request's client and binding", async () => {
		const e = evidence(adding("hwk"));
		const s = await serve({}, [e.module]);
		const registrar = { by: "devices", id: "d1" };
		s.state.answer = { ...asserted(now - 5000, false), registrar } as Asserted;
		await s.call({ assertion, proof: { any: ["shape"] } }, "pub", "thumb");
		s.state.answer = asserted(now - 5000);
		await s.call({ assertion, proof: null });
		const challenge = "c".repeat(43);
		expect(e.asked).toEqual([
			[
				{ any: ["shape"] },
				{ subject: "alice", challenge, userVerified: false, registrar },
				{
					client: expect.objectContaining({ id: "pub" }),
					binding: { member: "jkt", confirmation: "thumb", tokenType: "DPoP" },
				},
			],
			[
				null,
				{ subject: "alice", challenge, userVerified: true },
				{ client: expect.objectContaining({ id: "app" }) },
			],
		]);
	});

	it("is not asked by a request without its member, which logs in as before", async () => {
		const e = evidence(adding("hwk"));
		const s = await serve({}, [e.module]);
		const outcome = await s.call({ assertion });
		expect(e.asked).toEqual([]);
		expect(await amrOf(s, outcome)).toEqual(["pop"]);
		expect(outcome.kind === "issued" && outcome.body.refresh_token).toBe("fam.secret");
	});

	it("leaves the login as one without it where it adds nothing", async () => {
		const s = await serve({}, [evidence(() => ({ kind: "none" })).module]);
		const outcome = await s.call({ assertion, proof: "p" });
		expect(await amrOf(s, outcome)).toEqual(["pop"]);
		expect(outcome.kind === "issued" && outcome.body.refresh_token).toBe("fam.secret");
		expect(s.begun).toMatchObject([{ amr: ["pop"] }]);
	});

	it("refuses with the answer of every refusal, recording that evidence refused and nothing it said, and issuing nothing", async () => {
		const issued = issuing();
		const e = evidence(() => ({ kind: "refused", reason: "sent-text" }) as Verdict);
		const s = await serve({}, [e.module, issued.module]);
		const refused = await s.call({ assertion, proof: "p" });
		expect(s.events).toEqual([
			{
				kind: "passkey.login.refused",
				attributes: { client: "app", reason: "evidence_refused" },
				at: now,
			},
		]);
		expect([issued.asked, s.begun]).toEqual([[], []]);
		s.state.answer = { kind: "refused", reason: "signature" };
		expect(await s.call({ assertion })).toEqual(refused);
	});

	it("is not asked where the assertion, the scope, the boundary or the user is refused", async () => {
		const e = evidence(adding("hwk"));
		const s = await serve({}, [e.module]);
		const call = (more = {}) => s.call({ assertion, proof: "p", ...more });
		expect(await call({ scope: "admin" })).toMatchObject({ error: "invalid_scope" });
		s.state.answer = { kind: "refused", reason: "signature" };
		expect(await call()).toMatchObject({ error: "invalid_grant" });
		s.state.answer = asserted(now - 5000);
		s.state.user = { kind: "none" };
		expect(await call()).toMatchObject({ error: "invalid_grant" });
		s.state.user = { kind: "user", user: { subject: "alice", attributes: {} } };
		await s.app.get(subjectRevocation).revoke("alice");
		expect(await call()).toMatchObject({ error: "invalid_grant" });
		expect(s.events.map(({ attributes }) => attributes?.reason)).toEqual([
			"signature_invalid",
			"unknown_user",
			"authentication_revoked",
		]);
		expect(e.asked).toEqual([]);
	});

	it("is unavailable where it cannot tell, issuing nothing", async () => {
		const down = evidence(() => {
			throw new Unavailable("ledger");
		});
		const issued = issuing();
		const s = await serve({}, [down.module, issued.module]);
		await expect(s.call({ assertion, proof: "p" })).rejects.toSatisfy(isUnavailable);
		expect([s.events, issued.asked, s.begun]).toEqual([[], [], []]);
	});

	it("throws where it adds an amr it did not declare or answers no known kind, issuing nothing", async () => {
		const adds = ["hwk"];
		let verdict: unknown = { kind: "adds", amr: ["hwk", "mfa"] };
		const issued = issuing();
		const e = evidence(() => verdict as Verdict, "proof", adds);
		const s = await serve({}, [e.module, issued.module]);
		const call = () => s.call({ assertion, proof: "p" });
		await expect(call()).rejects.toThrow(TypeError);
		// Declared after boot checked what is declared.
		adds.push("mfa");
		await expect(call()).rejects.toThrow(TypeError);
		verdict = { kind: "other", amr: [] };
		await expect(call()).rejects.toThrow(TypeError);
		expect([issued.asked, s.begun]).toEqual([[], []]);
	});

	it("adds what each of two proves, every value once, and refuses where either does, the later unasked after the first", async () => {
		let first: Verdict = { kind: "adds", amr: ["hwk"] };
		const one = evidence(() => first);
		let second: Verdict = { kind: "adds", amr: ["hwk", "geo"] };
		const two = evidence(() => second, "place", ["hwk", "geo"]);
		const s = await serve({}, [one.module, two.module]);
		const both = { assertion, proof: "p", place: "q" };
		expect(await amrOf(s, await s.call(both))).toEqual(["pop", "hwk", "geo"]);
		second = { kind: "none" };
		expect(await amrOf(s, await s.call(both))).toEqual(["pop", "hwk"]);
		expect(s.begun).toEqual([]);
		second = { kind: "refused" };
		expect(await s.call(both)).toMatchObject({ error: "invalid_grant" });
		const before = two.asked.length;
		[first, second] = [{ kind: "refused" }, { kind: "none" }];
		expect(await s.call(both)).toMatchObject({ error: "invalid_grant" });
		expect(two.asked).toHaveLength(before);
	});

	it("refuses to start with evidence of a member the grant itself reads", async () => {
		for (const member of ["assertion", "scope", "acr_values"]) {
			await expect(
				serve({}, [evidence(adding("hwk"), member).module]),
				member,
			).rejects.toMatchObject({
				refusals: [
					{
						where: "webauthn-login",
						reason: `evidence of a member the grant itself reads: ${member}`,
					},
				],
			});
		}
	});

	it("refuses to start with evidence that declares it adds nothing, or pop, which every login has", async () => {
		for (const adds of [[], ["pop"], ["hwk", "pop"]]) {
			await expect(
				serve({}, [evidence(adding(), "proof", adds).module]),
				adds.join(),
			).rejects.toMatchObject({
				refusals: [
					{
						where: "webauthn-login",
						reason: "evidence whose declared amr is empty or holds pop: proof",
					},
				],
			});
		}
	});
});

describe("the acr of a login", () => {
	/** The logins a browser makes prove `pwd` and `pop`; the evidence beside an assertion adds `hwk`. */
	const others = defineModule({ name: "others", replicaSafe: false, takes: [] }, (m) => [
		m.contribute(amrSources).by(() => ({ name: "others", amr: ["pwd", "pop"] })),
		m.contribute(passkeyEvidence).by(() => ({
			member: "proof",
			adds: ["hwk"],
			judge: async () => ({ kind: "adds", amr: ["hwk"] }),
		})),
	]);
	const table = { phrh: [["pop", "hwk"]], pw: [["pwd"]], phr: [["pop"]], held: [["pop"], ["pwd"]] };
	const composed = (values: Record<string, string[][]> = table, on = true) =>
		serve(
			{ "acr-values": on },
			[acrModule, loginGatesModule, sessionStandIn, others],
			subjectRevocationStandIn,
			acrConfig(values),
		);
	const grantOf = async (s: Awaited<ReturnType<typeof serve>>, params: Record<string, unknown>) => {
		const outcome = await s.call({ assertion, ...params });
		if (outcome.kind !== "issued") expect.unreachable("the passkey is asserted");
		const check = await s.app.get(tokens).verifyAccess(String(outcome.body.access_token));
		if (check.kind !== "valid") expect.unreachable("the access token verifies");
		return check.grant;
	};
	const acrOf = async (...given: Parameters<typeof grantOf>) => (await grantOf(...given)).acr;
	const [pop, hwk] = [["pop"], ["pop", "hwk"]];

	it("is the first asked that the token's amr meet, one only this grant can meet too", async () => {
		const s = await composed();
		const asked = async (acr_values: string, more = {}) => {
			const { acr, amr } = await grantOf(s, { acr_values, ...more });
			return { acr, amr };
		};
		const proof = { proof: "p" };
		expect(await asked("phrh phr", proof)).toEqual({ acr: "phrh", amr: hwk });
		expect(await asked("phrh held phr")).toEqual({ acr: "held", amr: pop });
		expect(await asked("phr phrh", proof)).toEqual({ acr: "phr", amr: hwk });
		// The family says the acr its login met; where evidence added amr there is none.
		expect(s.begun.map(({ acr, amr }) => ({ acr, amr }))).toEqual([{ acr: "held", amr: pop }]);
	});

	it("is the current one where none asked is met, and none where none was asked", async () => {
		const s = await composed();
		for (const acr_values of ["pw phrh unknown", ""]) {
			expect(await acrOf(s, { acr_values }), acr_values).toBe("phr");
		}
		// One only this grant can meet is answered by its name alone.
		expect(await acrOf(s, { acr_values: "unknown", proof: "p" })).toBe("phr");
		for (const params of [{}, { acr_values: null }]) {
			expect(await acrOf(s, params)).toBeUndefined();
			expect(s.begun.at(-1)).not.toHaveProperty("acr");
		}
		await stop();
		const other = await composed({ pw: [["pwd"]] });
		expect(await acrOf(other, { acr_values: "pw" })).toBeUndefined();
	});

	it("refuses acr_values that is no string, before the challenge is taken", async () => {
		const s = await composed();
		for (const sent of [["phr"], 7, { phr: true }]) {
			expect(await s.call({ assertion, acr_values: sent })).toEqual({
				kind: "error",
				error: "invalid_request",
				description: "acr_values must be a string",
			});
		}
		expect(s.seen).toEqual([]);
	});

	it("is not answered, and acr_values not read, where the setting is off, as by default", async () => {
		expect(loginSection.parse({})["acr-values"]).toBe(false);
		const s = await composed({ phr: [["pop"]] }, false);
		for (const sent of ["phr", 7]) expect(await acrOf(s, { acr_values: sent })).toBeUndefined();
		expect(s.begun.some((begun) => "acr" in begun)).toBe(false);
	});

	it("changes nothing of an app that leaves it off by having acr and login-gates composed: no answer, no log line, no metadata but what others put in the table", async () => {
		const told = async (modules: Module[], config = {}) => {
			const items: string[] = [];
			const reader = defineModule(
				{ name: "reader", replicaSafe: false, takes: [metadata] },
				(m) => [
					m.contribute(issuancePolicies).by(async (c) => {
						const published = await c.collect(metadata);
						items.push(...published.filter((i) => i.value !== undefined).map((i) => i.name));
						return { name: "reader", judge: async () => ({ kind: "allowed" }) };
					}),
				],
			);
			const { log, lines } = recordingLog();
			const s = await serve({}, [...modules, reader], subjectRevocationStandIn, config, log);
			const outcome = await s.call({ assertion, acr_values: "phr" });
			if (outcome.kind !== "issued") expect.unreachable("the passkey is asserted");
			const check = await s.app.get(tokens).verifyAccess(String(outcome.body.access_token));
			const grant = check.kind === "valid" ? check.grant : check;
			await stop();
			const said = lines().map(({ level, event }) => `${level} ${event}`);
			return { members: Object.keys(outcome.body), grant, said, items };
		};
		const without = await told([]);
		const levels = [acrModule, loginGatesModule, sessionStandIn];
		expect(await told(levels)).toEqual(without);
		expect(without.said).toEqual(["info http.listening"]);
		// The operator's own table is what adds to the metadata, as it does without this grant.
		const tabled = await told([...levels, others], acrConfig({ phr: [["pop"]] }));
		expect([without.items, tabled.items]).toEqual([[], ["acr_values_supported"]]);
		// So does what another module offers the table, as mfa-acr does beside mfa.
		const offering = defineModule({ name: "offering", replicaSafe: false, takes: [] }, (m) => [
			m.contribute(acrEntries).by(() => ({ acr: "offered", sets: [["pwd"]] })),
		]);
		const offered = await told([...levels, others, offering]);
		expect(offered).toEqual({ ...without, items: ["acr_values_supported"] });
	});

	it("lets the table name an acr only this grant can meet, where it answers one and evidence adds the amr", async () => {
		const only = { phrh: [["pop", "hwk"]] };
		const refusals = [{ where: "acr.values.phrh" }];
		await composed(only);
		await stop();
		await expect(composed(only, false)).rejects.toMatchObject({ refusals });
		await expect(composed({ phrh: [["pop", "geo"]] })).rejects.toMatchObject({ refusals });
	});

	it("lets evidence read the metadata where the setting is off, asking for none of it", async () => {
		const reading = defineModule(
			{ name: "reading", replicaSafe: false, takes: [metadata] },
			(m) => [
				m.contribute(passkeyEvidence).by(async (c) => {
					await c.collect(metadata);
					return { member: "proof", adds: ["hwk"], judge: async () => ({ kind: "none" }) };
				}),
			],
		);
		const s = await serve({}, [acrModule, loginGatesModule, sessionStandIn, reading]);
		expect((await grantOf(s, { proof: "p" })).amr).toEqual(pop);
	});

	it("takes all it names with the setting on", async () => {
		const s = await composed();
		expect((await takesUnused(s.input))["webauthn-login"]).toBeUndefined();
	});
});

describe("the authentication options route", () => {
	it("answers the same options whatever else the body holds", async () => {
		const s = await serve();
		const json = (value: unknown) => ({
			headers: { "content-type": "application/json" },
			body: JSON.stringify(value),
		});
		const sent = {
			"a JSON username": json({ client_id: "app", username: "alice" }),
			"a large JSON body": json({ client_id: "app", userId: "alice", padding: "x".repeat(60_000) }),
			"a form": {
				headers: { "content-type": "application/x-www-form-urlencoded" },
				body: "username=bob&client_id=app",
			},
		};
		for (const [name, init] of Object.entries(sent)) {
			const answer = await s.ask(init);
			expect(answer.status, name).toBe(200);
			expect(answer.headers.get("cache-control"), name).toBe("no-store");
			expect(await answer.json(), name).toEqual(options);
		}
	});

	it("makes the challenge for the client_id the request names", async () => {
		const s = await serve();
		const form = { "content-type": "application/x-www-form-urlencoded" };
		expect((await s.ask()).status).toBe(200);
		expect((await s.ask({ headers: form, body: "client_id=pub" })).status).toBe(200);
		expect(s.requesters.asked).toEqual([
			{ by: "webauthn-login", id: "app" },
			{ by: "webauthn-login", id: "pub" },
		]);
	});

	it("refuses a missing client_id, and one that is not one non-empty string, making no challenge", async () => {
		const s = await serve();
		const json = (value: unknown) => ({
			headers: { "content-type": "application/json" },
			body: JSON.stringify(value),
		});
		const sent = {
			"no body": {},
			"no client_id": json({ username: "alice" }),
			"a form without one": {
				headers: { "content-type": "application/x-www-form-urlencoded" },
				body: "username=bob",
			},
			"a number": json({ client_id: 7 }),
			"a list": json({ client_id: ["app"] }),
			empty: json({ client_id: "" }),
			repeated: {
				headers: { "content-type": "application/x-www-form-urlencoded" },
				body: "client_id=app&client_id=pub",
			},
		};
		for (const [name, init] of Object.entries(sent)) {
			const answer = await s.ask(init);
			expect([answer.status, await answer.json()], name).toEqual([
				400,
				{ error: "invalid_request" },
			]);
			expect(answer.headers.get("cache-control"), name).toBe("no-store");
		}
		expect(s.requesters.asked).toEqual([]);
	});

	it("limits requests per source, then answers 429", async () => {
		const s = await serve({ requests: 2, window: "1m" });
		expect((await s.ask()).status).toBe(200);
		expect((await s.ask()).status).toBe(200);
		expect((await s.ask()).status).toBe(429);
	});

	it("counts requests over the window", async () => {
		const s = await serve({ requests: 1, window: "1m" });
		expect((await s.ask()).status).toBe(200);
		now += 59_000;
		expect((await s.ask()).status).toBe(429);
		now += 1_000;
		expect((await s.ask()).status).toBe(200);
	});

	it("answers 503 when the challenge cannot be kept", async () => {
		const s = await serve();
		s.state.down = true;
		expect((await s.ask()).status).toBe(503);
	});
});

describe("the operator section", () => {
	const takes = (value: Record<string, unknown>) => loginSection.safeParse(value).success;

	it("defaults to 60 requests in a window of 1m, read in seconds", () => {
		expect(loginSection.parse({})).toEqual({ requests: 60, window: 60, "acr-values": false });
	});

	it("reads the window as an operator writes it, with a unit, from 1s to 1d", () => {
		expect(loginSection.parse({ window: "30m" })).toMatchObject({ requests: 60, window: 1800 });
		const bounds = ["0s", "1s", "1d", "86401s"].map((window) => takes({ window }));
		expect(bounds).toEqual([false, true, true, false]);
		expect(takes({ window: "1500ms" })).toBe(false);
	});

	it("refuses to start with a window that names no unit, a number or digits alone", async () => {
		const unitless = [
			[60, "written with its unit, such as 30s"],
			["60", "duration must name its unit"],
		] as const;
		for (const [written, reason] of unitless) {
			await expect(serve({ window: written }), String(written)).rejects.toMatchObject({
				refusals: [{ where: "webauthn-login.window", reason }],
			});
		}
		expect(loginSection.safeParse({ window: "60" }).error?.issues).toMatchObject([
			{ path: ["window"], params: { problem: "missing-unit" } },
		]);
	});

	it("refuses to start with window-seconds, a name it no longer reads", async () => {
		await expect(serve({ "window-seconds": 60 })).rejects.toMatchObject({
			refusals: [{ where: "webauthn-login" }],
		});
		expect(takes({ "window-seconds": 60 })).toBe(false);
	});

	it("takes whole numbers of requests within bounds, and no other key", () => {
		expect([takes({ requests: 1 }), takes({ requests: 100_000 })]).toEqual([true, true]);
		const refused = {
			"no requests": { requests: 0 },
			"too many requests": { requests: 100_001 },
			"a fraction of requests": { requests: 1.5 },
			"an unknown key": { limit: 1 },
		};
		for (const [name, value] of Object.entries(refused)) expect(takes(value), name).toBe(false);
	});
});
