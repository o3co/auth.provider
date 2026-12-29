import { X509Certificate } from "node:crypto";
import { externalJwt } from "@mod/external-jwt";
import externalJwtModule from "@mod/external-jwt/module";
import { testSigner } from "@mod/external-jwt/testing";
import { assemble, defineModule, isUnavailable, kernelConfig, Unavailable } from "@mod/kernel";
import { quietRuntime, recordingLog } from "@mod/kernel/testing";
import {
	type Outbound,
	type OutboundRequest,
	type OutboundResponse,
	outbound,
} from "@mod/outbound";
import {
	type AuthorizationStart,
	type CodeExchange,
	UpstreamMismatch,
	UpstreamRefused,
} from "@mod/upstreams";
import { jwtVerify } from "jose";
import { beforeAll, describe, expect, it } from "vitest";
import { settingsOf } from "../src/settings.ts";
import { opened } from "../src/upstream.ts";
import { type Credential, credentialOf } from "./fixtures/certificates.ts";

const tenant = "72f988bf-86f1-41af-91ab-2d7cd011db47";
const another = "11111111-2222-4333-8444-555555555555";
const oid = "00000000-0000-0000-66f3-3332eca7ea81";
const client = "aaaaaaaa-0000-4000-8000-00000000000a";
const authority = "https://login.test";
const at = {
	authorize: `${authority}/${tenant}/oauth2/v2.0/authorize`,
	token: `${authority}/${tenant}/oauth2/v2.0/token`,
	logout: `${authority}/${tenant}/oauth2/v2.0/logout`,
	keys: `${authority}/${tenant}/discovery/v2.0/keys`,
};
const issuer = `${authority}/${tenant}/v2.0`;
const now = 1_800_000_000_000;
const seconds = now / 1000;
const clock = { now: () => now };
const runtime = quietRuntime({ clock });
const settings = settingsOf({ explained: () => undefined });

type Signer = Awaited<ReturnType<typeof testSigner>>;
let entra: Signer;
/** A key only another tenant's set publishes. */
let elsewhere: Signer;
/** Another key under the published one's ID: its signature does not hold. */
let stranger: Signer;
/** A published key of another kind. */
let elliptic: Signer;
let credential: Credential;
let unpaired: Credential;
beforeAll(async () => {
	[entra, elsewhere, stranger, elliptic, credential, unpaired] = await Promise.all([
		testSigner("RS256", "e1"),
		testSigner("RS256", "e2"),
		testSigner("RS256", "e1"),
		testSigner("ES256", "e3"),
		credentialOf("rsa"),
		credentialOf("rsa"),
	]);
});

/** An id_token Entra would issue for the login, with `more` (undefined leaves a claim out). */
const idToken = (more: Record<string, unknown> = {}, key = entra) =>
	key.sign(
		Object.fromEntries(
			Object.entries({
				iss: issuer,
				sub: "pairwise",
				aud: client,
				tid: tenant,
				oid,
				nonce: "n",
				iat: seconds,
				exp: seconds + 300,
				auth_time: seconds - 60,
				amr: ["pwd", "mfa"],
				...more,
			}).filter(([, value]) => value !== undefined),
		),
	);

const answer = (json: unknown, status = 200) => ({
	status,
	headers: new Map<string, string>(),
	body: new TextEncoder().encode(JSON.stringify(json)),
});
const granted = (token: string | undefined, more: Record<string, unknown> = {}) =>
	answer({
		access_token: "at",
		token_type: "Bearer",
		expires_in: 3599,
		scope: "openid profile",
		...(token === undefined ? {} : { id_token: token }),
		...more,
	});

type Answer = OutboundResponse | "unreachable";
async function open(world: { token?: Answer; settings?: Record<string, unknown> } = {}) {
	const asked: { url: string; request: OutboundRequest; hosts: readonly string[] | undefined }[] =
		[];
	const stub: Outbound = {
		fetch: async (url, request = {}, narrower = {}) => {
			asked.push({ url, request, hosts: narrower.hosts });
			const found =
				url === at.keys
					? answer({ keys: [entra.jwk, elliptic.jwk] })
					: url === at.token
						? (world.token ?? granted(await idToken()))
						: answer({}, 404);
			if (found === "unreachable") throw new Unavailable("stub");
			return found;
		},
	};
	const app = await assemble({
		modules: [
			defineModule({ name: "outbound", replicaSafe: false, takes: [] }, (m) => [
				m.provide(outbound).by(() => stub),
			]),
			externalJwtModule,
		],
		config: kernelConfig(),
		runtime,
	});
	const read = settings.parse({
		tenants: [tenant],
		"client-id": client,
		certificate: credential.cert,
		"private-key": credential.key,
		authority,
		...world.settings,
	});
	const recorded = recordingLog();
	const upstream = opened(read, stub, app.get(externalJwt), {
		clock,
		random: runtime.random,
		log: recorded.log,
		idp: "staff",
	});
	return { upstream, asked, logged: recorded.lines };
}

const start: AuthorizationStart = {
	state: "s",
	nonce: "n",
	challenge: "c",
	challengeMethod: "S256",
	redirectUri: "https://as.example/session/oauth/federation/staff/callback",
};
const exchange = (more: Partial<CodeExchange> = {}): CodeExchange => ({
	code: "c",
	verifier: "v",
	redirectUri: start.redirectUri,
	nonce: "n",
	iss: undefined,
	...more,
});
const outcome = (run: Promise<unknown>) =>
	run.then(
		(value) => value,
		(error) =>
			UpstreamRefused.is(error) ? "refused" : isUnavailable(error) ? "unavailable" : error,
	);
/** What a login with these claims comes to, and what was logged of it. */
const loginWith = async (claims: Record<string, unknown>, key?: Signer) => {
	const { upstream, logged } = await open({ token: granted(await idToken(claims, key)) });
	const came = await outcome(upstream.exchange(exchange()));
	return { came, logged: logged() };
};
const refusedFor = (reason: string) => ({
	came: "refused",
	logged: [{ level: "warn", event: "idp-entra.login_refused", fields: { idp: "staff", reason } }],
});

describe("idp-entra", () => {
	it("stands for the tenant's exact issuer, off which it reads no subject", async () => {
		const { upstream } = await open();
		expect(upstream.issuer).toBe(issuer);
		expect("subjectsFrom" in upstream).toBe(false);
		expect(upstream.clockSkewMs).toBe(30_000);
	});

	it("asks the tenant's own endpoint, with the login's nonce and the freshness the browser asked [oidc-core-3.1.2.1-y] [oidc-core-7.2.1-a] [rfc9700-2.1.1-f] [rfc9700-2.1.1-h] [rfc9700-2.1.2-a]", async () => {
		const { upstream } = await open();
		const asked = (url: string) => {
			const { origin, pathname, searchParams } = new URL(url);
			return [`${origin}${pathname}`, Object.fromEntries(searchParams)];
		};
		const request = {
			response_type: "code",
			client_id: client,
			redirect_uri: start.redirectUri,
			scope: "openid profile",
			state: "s",
			code_challenge: "c",
			code_challenge_method: "S256",
			nonce: "n",
		};
		expect(asked(upstream.authorizationUrl(start))).toEqual([at.authorize, request]);
		expect(
			asked(upstream.authorizationUrl({ ...start, prompt: "login", maxAgeSeconds: 0 })),
		).toEqual([at.authorize, { ...request, prompt: "login", max_age: "0" }]);
	});

	it("exchanges the code with an assertion for the token endpoint, new at each post, and no secret", async () => {
		const { upstream, asked } = await open();
		await upstream.exchange(exchange());
		await upstream.exchange(exchange());
		const posts = asked.filter((a) => a.url === at.token);
		expect(posts).toHaveLength(2);
		const { publicKey } = new X509Certificate(credential.cert);
		const ids = [];
		for (const { request } of posts) {
			const { client_assertion: assertion = "", ...form } = Object.fromEntries(
				new URLSearchParams(String(request.body)),
			);
			expect(form).toEqual({
				grant_type: "authorization_code",
				code: "c",
				redirect_uri: start.redirectUri,
				code_verifier: "v",
				client_id: client,
				client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
			});
			expect(request.credential).toBeUndefined();
			const { payload } = await jwtVerify(assertion, publicKey, {
				algorithms: ["PS256"],
				audience: at.token,
				issuer: client,
				subject: client,
				currentDate: new Date(now),
			});
			expect(payload.exp).toBe(seconds + 300);
			ids.push(payload.jti);
		}
		expect(new Set(ids).size).toBe(2);
		// Every request, the keys' too, reaches the authority's host alone.
		for (const a of asked) expect(a.hosts, a.url).toEqual(["login.test"]);
	});

	it("names the user by tenant and object ID, in lowercase, with the login's time, amr as Entra spells it, name and tokens", async () => {
		const token = await idToken({
			tid: tenant,
			oid: oid.toUpperCase(),
			amr: ["fido", "mfa"],
			name: "Alice",
		});
		const { upstream, logged } = await open({ token: granted(token) });
		expect(await upstream.exchange(exchange())).toEqual({
			subject: `${tenant}:${oid}`,
			amr: ["fido", "mfa"],
			authenticatedAt: (seconds - 60) * 1000,
			profile: { name: "Alice" },
			tokens: {
				accessToken: "at",
				tokenType: "Bearer",
				expiresInSeconds: 3599,
				scope: ["openid", "profile"],
				idToken: token,
			},
		});
		expect(logged()).toEqual([]);
	});

	it("hands on the name alone: no email or UPN, which an administrator could set to anyone's, and no picture", async () => {
		const { came } = await loginWith({
			email: "victim@corp.example",
			email_verified: true,
			preferred_username: "victim@corp.example",
			upn: "victim@corp.example",
			name: "Alice",
			picture: "https://p.example/a",
		});
		expect(came).toEqual({
			subject: `${tenant}:${oid}`,
			amr: ["pwd", "mfa"],
			authenticatedAt: (seconds - 60) * 1000,
			profile: { name: "Alice" },
			tokens: expect.any(Object),
		});
	});

	it("refuses a login of another tenant: its issuer, its tid, or a key only its set publishes", async () => {
		const theirs = `${authority}/${another}/v2.0`;
		for (const [named, claims, key] of [
			["its issuer and tid", { iss: theirs, tid: another }, entra],
			["its issuer with our tid", { iss: theirs }, entra],
			["the issuer with a placeholder", { iss: `${authority}/{tenantid}/v2.0` }, entra],
			["its key", {}, elsewhere],
		] as const) {
			expect(await loginWith(claims, key), named).toEqual({ came: "refused", logged: [] });
		}
		expect(await loginWith({ tid: another })).toEqual(refusedFor("tenant"));
	});

	it("refuses, saying why without a value, a login that does not say the directory's IDs, when or how", async () => {
		for (const no of [undefined, "", "alice", 7, `${oid}0`, ` ${oid}`]) {
			expect(await loginWith({ oid: no }), `oid ${no}`).toEqual(refusedFor("directory_id"));
			expect(await loginWith({ tid: no }), `tid ${no}`).toEqual(refusedFor("directory_id"));
		}
		expect(await loginWith({ auth_time: undefined })).toEqual(refusedFor("auth_time"));
		for (const amr of [undefined, "mfa", ["mfa", 1], { 0: "mfa" }, null]) {
			expect(await loginWith({ amr }), JSON.stringify(amr)).toEqual(refusedFor("amr"));
		}
	});

	it("takes a callback without iss, as Entra sends none, and refuses another's before its code is used [rfc9700-2.1-e] [rfc9700-4.4.2.2-b]", async () => {
		const { upstream, asked } = await open();
		for (const iss of [
			"",
			`${issuer}/`,
			`${authority}/${another}/v2.0`,
			`${authority}/{tenantid}/v2.0`,
			"https://evil.example",
		]) {
			expect(await outcome(upstream.exchange(exchange({ iss }))), iss).toBe("refused");
		}
		expect(asked).toEqual([]);
		for (const iss of [undefined, issuer]) {
			expect(await upstream.exchange(exchange({ iss }))).toMatchObject({
				subject: `${tenant}:${oid}`,
			});
		}
	});

	it("refuses an id_token that does not hold for this client and login [oidc-core-2-v] [oidc-core-3.1.3.7-b] [oidc-core-3.1.3.7-d] [oidc-core-3.1.3.7-e] [oidc-core-3.1.3.7-h] [oidc-core-3.1.3.7-i] [oidc-core-3.1.3.7-j] [oidc-core-3.1.3.7-k] [oidc-core-16.3-a] [rfc9700-2.1.1-e] [rfc9700-4.5.3.2-a]", async () => {
		const cases = {
			"another nonce": { nonce: "other" },
			"no nonce": { nonce: undefined },
			"another audience": { aud: "other" },
			"another audience beside the client": { aud: [client, "other"], azp: client },
			"another authorized party": { azp: "other" },
			"no subject": { sub: undefined },
			"no issue time": { iat: undefined },
			expired: { exp: seconds - 31 },
			"a login time ahead of the clock allowance": { auth_time: seconds + 31 },
			"another access token's hash": { at_hash: "AAAAAAAAAAAAAAAAAAAAAA" },
		};
		for (const [named, claims] of Object.entries(cases)) {
			expect((await loginWith(claims)).came, named).toBe("refused");
		}
		expect((await loginWith({}, stranger)).came, "a forged signature").toBe("refused");
		expect((await loginWith({}, elsewhere)).came, "an unpublished key").toBe("refused");
		expect((await loginWith({}, elliptic)).came, "an algorithm not taken").toBe("refused");
	});

	it("goes by its settings: the assertion's lifetime, the algorithms and the clock allowance", async () => {
		const settings = {
			"client-assertion-lifetime": "10m",
			algorithms: ["ES256"],
			"clock-skew": "5s",
		};
		const cameTo = async (claims: Record<string, unknown>) => {
			const world = await open({ settings, token: granted(await idToken(claims, elliptic)) });
			return { ...world, came: await outcome(world.upstream.exchange(exchange())) };
		};
		const { upstream, asked, came } = await cameTo({ auth_time: seconds + 4 });
		expect(came).toMatchObject({ subject: `${tenant}:${oid}` });
		expect(upstream.clockSkewMs).toBe(5_000);
		const body = asked.find((a) => a.url === at.token)?.request.body;
		const assertion = new URLSearchParams(String(body)).get("client_assertion") ?? "";
		const { payload } = await jwtVerify(assertion, new X509Certificate(credential.cert).publicKey, {
			currentDate: new Date(now),
		});
		expect(payload.exp).toBe(seconds + 600);
		for (const ahead of [{ auth_time: seconds + 6 }, { iat: seconds + 6 }]) {
			expect((await cameTo(ahead)).came, JSON.stringify(ahead)).toBe("refused");
		}
		// By default, 30 seconds.
		expect((await loginWith({ iat: seconds + 29 })).came).toMatchObject({ amr: ["pwd", "mfa"] });
	});

	it("takes the scope asked where the answer says none", async () => {
		const { upstream } = await open({
			token: granted(await idToken(), { scope: undefined }),
		});
		expect((await upstream.exchange(exchange())).tokens?.scope).toEqual(["openid", "profile"]);
	});

	it("refuses an answer without an id_token or a refusal, and is unavailable when Entra cannot be reached [oidc-core-3.1.3.5-a]", async () => {
		const cameTo = async (token: Answer) =>
			outcome((await open({ token })).upstream.exchange(exchange()));
		expect(await cameTo(granted(undefined))).toBe("refused");
		expect(await cameTo(answer({ error: "invalid_client" }, 401))).toBe("refused");
		expect(await cameTo("unreachable")).toBe("unavailable");
	});

	it("refuses boot, at its key, for a key that is not the certificate's", async () => {
		const opening = open({ settings: { "private-key": unpaired.key } });
		await expect(opening).rejects.toSatisfy(
			(error) => UpstreamMismatch.is(error) && error.at.join() === "private-key",
		);
	});

	it("ends the session at the tenant's own logout, and offers no refresh and no delegation", async () => {
		const { upstream } = await open();
		const end = upstream.endSession?.({
			idTokenHint: "hint",
			postLogoutRedirectUri: "https://app.example/bye",
			state: "st",
		});
		const url = new URL(String(end));
		expect(`${url.origin}${url.pathname}`).toBe(at.logout);
		expect(Object.fromEntries(url.searchParams)).toEqual({
			id_token_hint: "hint",
			post_logout_redirect_uri: "https://app.example/bye",
			state: "st",
			client_id: client,
		});
		expect([upstream.refresh, upstream.delegation]).toEqual([undefined, undefined]);
	});
});
