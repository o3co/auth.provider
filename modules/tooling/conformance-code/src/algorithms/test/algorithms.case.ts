import { createHash, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { areaTarget, type Fake, fakeHttp, type Started } from "@mod/conformance";
import type { ClientScene } from "@mod/conformance-oauth";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { codeScene } from "../../main.ts";
import { backChannel, browserAt, succeeded } from "../../testing.ts";

const issuer = "https://issuer.example";
const user = { username: "alice", password: "correct horse battery" };
const verifier = "v".repeat(43);
const challenge = createHash("sha256").update(verifier).digest("base64url");

/** The old key, the new one, and one of a ring no setting names. */
const made = {
	RS256: { kid: "old", ...generateKeyPairSync("rsa", { modulusLength: 2048 }) },
	"ML-DSA-65": { kid: "new", ...generateKeyPairSync("ml-dsa-65") },
	ES384: { kid: "spare", ...generateKeyPairSync("ec", { namedCurve: "P-384" }) },
};
type Alg = keyof typeof made;
const pem = (alg: Alg) => made[alg].privateKey.export({ format: "pem", type: "pkcs8" }).toString();
const ring = (alg: Alg) => ({ alg, kid: made[alg].kid, privatePem: pem(alg) });

const digest = (alg: Alg) => ({ RS256: "sha256", ES384: "sha384", "ML-DSA-65": undefined })[alg];
const partOf = (part: object) => Buffer.from(JSON.stringify(part)).toString("base64url");
/** These claims signed with a ring's own key, as whoever could forge under its algorithm would. */
function signedBy(alg: Alg, typ: string, claims: object) {
	const { kid, privateKey } = made[alg];
	const input = `${partOf({ alg, typ, kid })}.${partOf(claims)}`;
	const key =
		alg === "ES384" ? { key: privateKey, dsaEncoding: "ieee-p1363" as const } : privateKey;
	return `${input}.${sign(digest(alg), Buffer.from(input), key).toString("base64url")}`;
}
const read = (token: string, at: 0 | 1) =>
	JSON.parse(Buffer.from(token.split(".")[at] ?? "", "base64url").toString());

const client = (id: string, more: Partial<ClientScene>): ClientScene => ({
	id,
	kind: "confidential",
	method: "client_secret_post",
	secret: `${id}-secret-0123456789abcdef`,
	grants: ["authorization_code"],
	scopes: ["openid"],
	audiences: ["https://api.example"],
	redirectUris: [`https://${id}.example/cb`],
	firstParty: true,
	...more,
});

describe.skipIf(areaTarget().differs("signs-by-chosen-algorithm"))(
	"a deployment on its way from one signing algorithm to another",
	() => {
		let told: Fake;
		let running: Started;
		let base = "";
		beforeAll(async () => {
			told = await fakeHttp(() => ({ status: 200 }));
			running = await areaTarget().start(
				codeScene({
					issuer,
					keys: {
						signing: {
							kid: made.RS256.kid,
							alg: "RS256",
							privatePem: pem("RS256"),
							publicPem: made.RS256.publicKey.export({ format: "pem", type: "spki" }).toString(),
						},
						rings: { next: ring("ML-DSA-65"), spare: ring("ES384") },
						accessTokens: {
							alg: "ML-DSA-65",
							alsoAccepted: [{ alg: "RS256", expiresAt: "2999-01-01T00:00:00Z" }],
						},
						idTokenAlgorithms: ["RS256", "ML-DSA-65"],
					},
					clients: [
						client("stays", { logout: { backchannelLogoutUri: `${told.base}/stays` } }),
						client("moved", {
							idTokenAlg: "ML-DSA-65",
							logout: { backchannelLogoutUri: `${told.base}/moved` },
						}),
					],
					users: [{ identifier: user.username, password: user.password }],
					discovery: true,
					introspection: true,
					userinfo: true,
					logout: { allowed: [told.base] },
					login: { attempts: 100 },
				}),
			);
			if (running.kind !== "running") throw new Error(`refused:\n${running.output}`);
			base = running.baseUrl;
		});
		afterAll(async () => {
			if (running?.kind === "running") await running.stop();
			await told?.stop();
		});

		/** A browser signed in afresh, and the tokens a client's code gives in its session. */
		function signedIn() {
			const browser = browserAt(() => base, issuer, user);
			const tokensFor = async (id: string) => {
				const answer = await browser.authorize({
					response_type: "code",
					client_id: id,
					redirect_uri: `https://${id}.example/cb`,
					state: "s",
					scope: "openid",
					code_challenge: challenge,
					code_challenge_method: "S256",
				});
				const res = await fetch(`${base}/oauth/token`, {
					method: "POST",
					headers: { ...backChannel, "content-type": "application/x-www-form-urlencoded" },
					body: new URLSearchParams({
						grant_type: "authorization_code",
						client_id: id,
						client_secret: `${id}-secret-0123456789abcdef`,
						code: answer.at?.searchParams.get("code") ?? "",
						redirect_uri: `https://${id}.example/cb`,
						code_verifier: verifier,
					}),
				});
				const body = (await succeeded(res, "the token endpoint")) as Record<string, string>;
				return { idToken: String(body.id_token), accessToken: String(body.access_token) };
			};
			return { browser, tokensFor };
		}
		const active = async (token: string) => {
			const res = await fetch(`${base}/oauth/introspect`, {
				method: "POST",
				headers: { ...backChannel, "content-type": "application/x-www-form-urlencoded" },
				body: new URLSearchParams({
					token,
					client_id: "stays",
					client_secret: "stays-secret-0123456789abcdef",
				}),
			});
			return ((await succeeded(res, "introspection")) as { active: boolean }).active;
		};
		const userinfo = async (token: string) =>
			(await fetch(`${base}/oauth/userinfo`, { headers: { authorization: `Bearer ${token}` } }))
				.status;
		/** A logout asked with this hint, by the browser holding the session. */
		const logout = async (at: ReturnType<typeof signedIn>, hint: string) =>
			fetch(`${base}/oauth/logout?${new URLSearchParams({ id_token_hint: hint })}`, {
				redirect: "manual",
				headers: at.browser.headers({ cookie: await at.browser.login() }),
			});

		it("lists for ID tokens what the operator lists, and publishes every ring's key [oidc-discovery-3-z] [oidc-discovery-3-aa]", async () => {
			const metadata = (await succeeded(
				await fetch(`${base}/.well-known/openid-configuration`),
				"the metadata document",
			)) as Record<string, unknown>;
			expect(metadata.id_token_signing_alg_values_supported).toEqual(["RS256", "ML-DSA-65"]);
			const { keys } = (await succeeded(
				await fetch(`${base}/.well-known/jwks.json`),
				"the key set",
			)) as { keys: Record<string, unknown>[] };
			expect(keys.map((k) => [k.kid, k.alg])).toEqual([
				["old", "RS256"],
				["new", "ML-DSA-65"],
				["spare", "ES384"],
			]);
			expect(keys[1]).toMatchObject({ kty: "AKP" });
			expect(
				keys.flatMap(Object.keys).filter((m) => ["priv", "d", "p", "q", "k"].includes(m)),
			).toEqual([]);
		});

		it("signs access tokens with the algorithm chosen, takes the one still accepted, and none made with another ring's key", async () => {
			const { accessToken } = await signedIn().tokensFor("stays");
			const { alg, typ } = read(accessToken, 0);
			expect(alg).toBe("ML-DSA-65");
			const claims = read(accessToken, 1);
			for (const [token, taken] of [
				[accessToken, true],
				[signedBy("RS256", typ, claims), true],
				[signedBy("ES384", typ, claims), false],
			] as const) {
				expect(await active(token), read(token, 0).alg).toBe(taken);
				expect(await userinfo(token), read(token, 0).alg).toBe(taken ? 200 : 401);
			}
		});

		it("signs each client's ID token and logout token with the algorithm it registered, or the default [oidc-bcl-2.6-a]", async () => {
			const at = signedIn();
			const expected = { stays: "RS256", moved: "ML-DSA-65" } as const;
			const before = told.received.length;
			const hints: string[] = [];
			for (const [id, alg] of Object.entries(expected)) {
				const { idToken } = await at.tokensFor(id);
				expect(read(idToken, 0).alg, id).toBe(alg);
				hints.push(idToken);
			}
			expect((await logout(at, hints[1] ?? "")).status).toBe(200);
			for (let i = 0; i < 100 && told.received.length < before + 2; i++) {
				await new Promise((resolve) => setTimeout(resolve, 50));
			}
			const received = told.received.slice(before);
			expect(received.map((r) => r.path).sort()).toEqual(["/moved", "/stays"]);
			for (const { path, body } of received) {
				const alg = expected[path.slice(1) as keyof typeof expected];
				const token = new URLSearchParams(String(body)).get("logout_token") ?? "";
				expect(read(token, 0), path).toMatchObject({ alg, kid: made[alg].kid });
				const [header, claims, signature] = token.split(".");
				const held = verify(
					digest(alg),
					Buffer.from(`${header}.${claims}`),
					createPublicKey(made[alg].privateKey),
					Buffer.from(signature ?? "", "base64url"),
				);
				expect(held, path).toBe(true);
			}
		});

		it("refuses a hint made with a ring's key the operator did not list, the session kept, and takes one under any listed", async () => {
			const at = signedIn();
			const { idToken } = await at.tokensFor("stays");
			const claims = read(idToken, 1);
			const refused = await logout(at, signedBy("ES384", "JWT", claims));
			expect(refused.status).toBe(400);
			expect(await refused.json()).toMatchObject({ error: "invalid_token" });
			expect(read((await at.tokensFor("stays")).idToken, 1).sid).toBe(claims.sid);
			expect((await logout(at, signedBy("ML-DSA-65", "JWT", claims))).status).toBe(200);
		});
	},
);
