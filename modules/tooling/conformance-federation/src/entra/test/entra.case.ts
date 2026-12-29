import { createHash, generateKeyPairSync } from "node:crypto";
import { type AreaScene, areaTarget, type Started } from "@mod/conformance";
import type { ClientScene } from "@mod/conformance-oauth";
import { secondFactorArea } from "@mod/conformance-second-factor";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type Browser, browser as openBrowser, probeClient } from "../../../test/browser.ts";
import { entraIdp, federationScene, type IdpScene, landedStatus } from "../../main.ts";
import { type EntraAuthorized, type EntraCredential, entraCredential, fakeEntra } from "./entra.ts";

const origin = "https://issuer.example";
const landing = "https://app.example/home";
const callback = "https://app.example/cb";
const loggedOut = "https://app.example/after-logout";
const verifier = "e".repeat(43);
const pair = generateKeyPairSync("ed25519");
const tenant = "0b6f1c52-1d0e-4a57-9f0e-6a5b8c3d2e10";
const otherTenant = "7c1d2e3f-4a5b-4c6d-8e7f-901a2b3c4d5e";
const personalAccounts = "9188040d-6c67-4c5b-b112-36a304b66dad";
const clientId = "5f0c9d1e-2b3a-4c5d-8e6f-7a8b9c0d1e2f";
const oids = {
	alice: "11111111-aaaa-4bbb-8ccc-000000000001",
	bob: "11111111-aaaa-4bbb-8ccc-000000000002",
	nobody: "11111111-aaaa-4bbb-8ccc-000000000009",
};
/** A client handed the upstream's tokens, and so able to log out there. */
const receiver: ClientScene = {
	id: "portal",
	kind: "confidential",
	method: "client_secret_post",
	secret: "portal-secret-0123456789abcdef",
	grants: ["authorization_code", "refresh_token"],
	scopes: ["openid", "read"],
	defaultScopes: ["read"],
	audiences: ["portal"],
	redirectUris: [callback],
	firstParty: true,
	upstreamTokens: { postLogoutRedirectUris: [loggedOut] },
};

let entra: Awaited<ReturnType<typeof fakeEntra>>;
let credential: EntraCredential;
/** A certificate the client's registration does not hold. */
let unregistered: EntraCredential;

const staff = (more: Partial<IdpScene> = {}): IdpScene => ({
	name: "staff",
	type: "entra",
	issuer: entra.base,
	clientId,
	entra: { tenants: [tenant], ...credential },
	...more,
});
const sceneWith = (idps: readonly IdpScene[]) =>
	federationScene({
		origin,
		keys: {
			signing: {
				kid: "e",
				alg: "EdDSA",
				privatePem: pair.privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
				publicPem: pair.publicKey.export({ format: "pem", type: "spki" }).toString(),
			},
		},
		idps,
		landing,
		returnTargets: [],
		users: (["alice", "bob"] as const).map((identifier) => ({
			identifier,
			password: "correct horse battery",
			upstream: { idp: "staff", subject: `${tenant}:${oids[identifier]}` },
		})),
		clients: [probeClient, receiver],
		keepsUpstreamTokens: true,
	});

/** A deployment on the scene `made` gives, for the scenes beside it. */
function deployed(made: () => AreaScene) {
	let running: Started;
	let base = "";
	beforeAll(async () => {
		running = await areaTarget().start(made());
		if (running.kind !== "running") throw new Error(`refused:\n${running.output}`);
		base = running.baseUrl;
	});
	afterAll(async () => {
		if (running?.kind === "running") await running.stop();
	});
	return {
		browser: () => openBrowser(() => base, origin),
		post: async (path: string, form: Record<string, string>, more: Record<string, string> = {}) =>
			fetch(`${base}${path}`, {
				method: "POST",
				redirect: "manual",
				headers: {
					"x-forwarded-proto": "https",
					"x-forwarded-for": "198.51.100.61",
					"content-type": "application/x-www-form-urlencoded",
					...more,
				},
				body: new URLSearchParams(form),
			}),
	};
}

/** Starts a login and authorizes it at Entra; answers what was asked there and the callback's query. */
async function authorized(b: Browser, as: EntraAuthorized, idp = "staff", query = "") {
	const started = await b.get(`/session/oauth/federation/${idp}${query}`);
	expect(started.status).toBe(302);
	return {
		at: new URL(started.location),
		query: entra.authorize(started.location, as),
	};
}
const answer = (b: Browser, query: URLSearchParams, idp = "staff") =>
	b.get(`/session/oauth/federation/${idp}/callback?${query}`);
/** A whole login, to the callback's answer. */
const login = async (b: Browser, as: EntraAuthorized, idp?: string, query?: string) =>
	answer(b, (await authorized(b, as, idp, query)).query, idp);

describe.runIf(areaTarget().can(entraIdp))("federation through Entra", () => {
	beforeAll(async () => {
		[credential, unregistered] = await Promise.all([entraCredential(), entraCredential()]);
		entra = await fakeEntra({
			id: clientId,
			tenants: [tenant, otherTenant],
			certificates: [credential.certificate],
		});
	});
	afterAll(async () => {
		await entra?.stop();
	});

	describe("one tenant's users", () => {
		const d = deployed(() =>
			sceneWith([
				staff(),
				staff({ name: "unregistered", entra: { tenants: [tenant], ...unregistered } }),
			]),
		);

		/** Refused as an answer that proves no login, with no session. */
		const refuses = async (as: EntraAuthorized, idp?: string) => {
			const b = d.browser();
			const back = await login(b, as, idp);
			return [back.status, await b.session()];
		};

		it("logs a user in by their object ID in the tenant, asking at the tenant for no email", async () => {
			const b = d.browser();
			const { at, query } = await authorized(b, { oid: oids.alice });
			expect(at.pathname).toBe(`/${tenant}/oauth2/v2.0/authorize`);
			expect(at.searchParams.get("scope")).toBe("openid profile");
			const back = await answer(b, query);
			expect([back.status, back.location]).toEqual([landedStatus(), landing]);
			expect(await b.session()).toBe(true);
		});

		it("proves itself with an assertion of its certificate's, a new one each login; one Entra holds no certificate for is refused", async () => {
			// The fake takes an assertion once, so the second login carries another.
			for (const _ of [1, 2]) {
				expect((await login(d.browser(), { oid: oids.bob })).status).toBe(landedStatus());
			}
			expect(await refuses({ oid: oids.alice }, "unregistered")).toEqual([502, false]);
		});

		it("knows a user by object ID alone, never by an email or user name another carries", async () => {
			const claims = { email: "alice@corp.example", preferred_username: "alice@corp.example" };
			const known = d.browser();
			await login(known, { oid: oids.alice, claims });
			const subject = await known.loggedInAs();
			expect(subject).toBeDefined();
			expect(await refuses({ oid: oids.nobody, claims })).toEqual([401, false]);
			const other = d.browser();
			await login(other, { oid: oids.bob, claims });
			expect(await other.loggedInAs()).not.toBe(subject);
		});

		it("takes the object ID in either case as one user", async () => {
			const as = async (oid: string) => {
				const b = d.browser();
				await login(b, { oid });
				return b.loggedInAs();
			};
			const lower = await as(oids.alice);
			expect(lower).toBeDefined();
			expect(await as(oids.alice.toUpperCase())).toBe(lower);
		});

		it("refuses an id_token of another tenant's: its issuer, its tenant ID, or its key alone [oidc-core-3.1.3.7-d] [oidc-core-3.1.3.7-i]", async () => {
			const oid = oids.alice;
			const cases: Record<string, EntraAuthorized> = {
				"another's issuer": { oid, issuedBy: otherTenant },
				"another's tenant ID": { oid, claims: { tid: otherTenant } },
				"another's both": { oid, issuedBy: otherTenant, claims: { tid: otherTenant } },
				"another's key": { oid, signedWith: "other-tenant" },
				"a key no set holds": { oid, signedWith: "unpublished" },
			};
			for (const [named, as] of Object.entries(cases)) {
				expect(await refuses(as), named).toEqual([502, false]);
			}
		});

		it("refuses an id_token that lacks what a login rests on: who, when and how", async () => {
			for (const lacking of ["oid", "tid", "auth_time", "amr"]) {
				const as = { oid: oids.alice, claims: { [lacking]: undefined } };
				expect(await refuses(as), lacking).toEqual([502, false]);
			}
		});

		it("refuses an id_token for another login [oidc-core-3.1.3.7-k]", async () => {
			const as = { oid: oids.alice, claims: { nonce: "not-this-login" } };
			expect(await refuses(as)).toEqual([502, false]);
		});

		it("refuses an answer naming another issuer before its code is used [rfc9700-4.4.2.1-a] [rfc9700-2.1-e] [rfc9700-2.1-f]", async () => {
			for (const iss of ["https://evil.example", `${entra.base}/${otherTenant}/v2.0`]) {
				const b = d.browser();
				const { query } = await authorized(b, { oid: oids.alice });
				query.set("iss", iss);
				expect((await answer(b, query)).status, iss).toBe(502);
				expect(entra.tokenCalls).not.toContain(query.get("code"));
				expect(await b.session()).toBe(false);
			}
		});

		it("passes a request to log in again on to Entra, and refuses a login older than the max age [oidc-core-3.1.3.7-n]", async () => {
			const asked = "?prompt=login&max_age=60";
			const b = d.browser();
			const { at, query } = await authorized(b, { oid: oids.alice }, "staff", asked);
			expect([at.searchParams.get("prompt"), at.searchParams.get("max_age")]).toEqual([
				"login",
				"60",
			]);
			expect((await answer(b, query)).status).toBe(landedStatus());
			const stale = d.browser();
			const auth_time = Math.floor(Date.now() / 1000) - 3600;
			const back = await login(stale, { oid: oids.alice, claims: { auth_time } }, "staff", asked);
			expect([back.status, back.body?.error]).toEqual([401, "login_required"]);
			expect(await stale.session()).toBe(false);
		});

		it("logs out at the tenant, with the login's id_token as its hint [oidc-rpinit-2-l] [oidc-rpinit-2-m]", async () => {
			const b = d.browser();
			await login(b, { oid: oids.alice });
			const idToken = entra.idTokens.at(-1);
			const code_challenge = createHash("sha256").update(verifier).digest("base64url");
			const asked = await b.get(
				`/oauth/authorize?${new URLSearchParams({
					response_type: "code",
					client_id: receiver.id,
					redirect_uri: callback,
					scope: "openid read",
					state: "s",
					code_challenge,
					code_challenge_method: "S256",
				})}`,
			);
			const tokens = await d.post("/oauth/token", {
				grant_type: "authorization_code",
				code: new URL(asked.location).searchParams.get("code") ?? "",
				redirect_uri: callback,
				code_verifier: verifier,
				client_id: receiver.id,
				client_secret: receiver.secret ?? "",
			});
			const { access_token } = (await tokens.json()) as { access_token: string };
			const out = await d.post(
				"/oauth/federation/staff/logout",
				{ post_logout_redirect_uri: loggedOut, state: "st-1" },
				{ authorization: `Bearer ${access_token}` },
			);
			expect(out.status).toBe(303);
			const to = new URL(out.headers.get("location") ?? "");
			expect(`${to.origin}${to.pathname}`).toBe(`${entra.base}/${tenant}/oauth2/v2.0/logout`);
			expect(Object.fromEntries(to.searchParams)).toMatchObject({
				id_token_hint: idToken,
				post_logout_redirect_uri: loggedOut,
				state: "st-1",
			});
		});
	});

	describe("a deployment that needs a second factor", () => {
		const d = deployed(() => {
			const federation = sceneWith([staff({ upstreamAmr: { mfa: "mfa" } })]);
			const [name, part] = secondFactorArea.part({ mode: "required" });
			return { parts: { ...federation.parts, [name]: part } };
		});

		it("takes Entra's word for the second factor where its amr says `mfa`, and holds a login whose amr does not", async () => {
			const proved = d.browser();
			const back = await login(proved, { oid: oids.alice, claims: { amr: ["pwd", "mfa"] } });
			expect([back.status, back.location]).toEqual([landedStatus(), landing]);
			expect(await proved.session()).toBe(true);
			const alone = d.browser();
			expect((await login(alone, { oid: oids.bob })).status).toBe(403);
			expect(await alone.session()).toBe(false);
		});
	});

	describe("boot", () => {
		const started = async (more: Partial<NonNullable<IdpScene["entra"]>>) => {
			const at = await areaTarget().start(
				sceneWith([staff({ entra: { tenants: [tenant], ...credential, ...more } })]),
			);
			if (at.kind === "running") await at.stop();
			return at.kind === "running" ? "running" : at.output;
		};

		it("starts on the settings the refusals below change one thing of", async () => {
			expect(await started({})).toBe("running");
		});

		it("refuses the tenant of personal accounts, more than one tenant, and a key not the certificate's, naming each", async () => {
			const [personal, several, key] = await Promise.all([
				started({ tenants: [personalAccounts] }),
				started({ tenants: [tenant, otherTenant] }),
				started({ privateKey: unregistered.privateKey }),
			]);
			expect(personal).toContain("federation.idps.staff.tenants");
			expect(several).toContain("federation.idps.staff.tenants");
			expect(key).toContain("federation.idps.staff.private-key");
		});
	});
});
