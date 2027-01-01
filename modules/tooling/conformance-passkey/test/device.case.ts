import { generateKeyPairSync, type KeyObject, randomUUID } from "node:crypto";
import { areaTarget, type Fake, fakeHttp, type Scripted, sceneOf } from "@mod/conformance";
import { codeArea } from "@mod/conformance-code";
import { identityArea } from "@mod/conformance-identity";
import { keysArea } from "@mod/conformance-keys";
import { oauthArea } from "@mod/conformance-oauth";
import { secondFactorArea } from "@mod/conformance-second-factor";
import { browser, issuer, password, running } from "@mod/conformance-second-factor/testing";
import { usersLedger } from "@mod/ledger-fakes";
import { signerKeysLedger } from "@mod/signer-keys-http/testing";
import {
	type Client,
	type CreationOptions,
	type RequestOptions,
	softwareAuthenticator,
} from "@mod/webauthn/testing";
import { calculateJwkThumbprint, exportJWK, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type PasskeyPart, passkeyArea } from "../src/area.ts";

const passkeyGrant = "urn:o3co:oauth:grant-type:webauthn";
const assertionGrant = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const phones = "https://phones.example";
const signing = generateKeyPairSync("ed25519");
const at: Client = { origin: issuer };
const secret = "app-secret-0123456789abcdef";
const proxied = {
	"x-forwarded-proto": "https",
	"x-forwarded-for": "198.51.100.41",
	"x-forwarded-host": new URL(issuer).host,
};

type Keys = { readonly publicKey: KeyObject; readonly privateKey: KeyObject };
/** A handset: the signer its ledger knows it by, and the key it keeps. */
interface Device {
	readonly signer: string;
	readonly key: Keys;
}
type Authenticator = ReturnType<typeof softwareAuthenticator>;
type Answer = { readonly status: number; readonly body: Record<string, unknown> };

const device = (signer: string): Device => ({ signer, key: generateKeyPairSync("ed25519") });
/** alice's two handsets, and bob's. */
const [aliceOld, aliceNew, bobs] = [device("alice-old"), device("alice-new"), device("bobs")];
const linked = (subject: string, { signer }: Device) => ({
	identifier: signer,
	password,
	subject,
	upstream: { idp: "phones", subject: signer },
});

/** The operator's one ledger: who signs each handset in, and the handsets' keys, each in hardware. */
function ledgers() {
	const users = usersLedger([
		{ identifier: "alice", password },
		{ identifier: "bob", password },
		linked("alice", aliceOld),
		linked("alice", aliceNew),
		linked("bob", bobs),
	]);
	const signers = signerKeysLedger(phones);
	const enroll = ({ signer, key }: Device, storage?: string) =>
		signers.enroll(signer, key.publicKey.export({ format: "jwk" }), storage);
	for (const each of [aliceOld, aliceNew, bobs]) enroll(each, "hardware");
	/** What the signers' ledger answers instead, for a scene's while. */
	const state: { instead?: Scripted | undefined } = {};
	let fake: Fake | undefined;
	return {
		...{ users, signers, enroll, state },
		base: () => fake?.base ?? "",
		start: async () => {
			fake = await fakeHttp((asked) => {
				const answer = signers.answer(asked);
				if (answer) return state.instead ?? answer;
				return users.answer(asked) ?? { status: 404 };
			});
		},
		stop: async () => fake?.stop(),
	};
}

const pem = (key: KeyObject, type: "pkcs8" | "spki") =>
	key.export({ format: "pem", type }).toString();

interface Said {
	readonly device?: Partial<NonNullable<PasskeyPart["device"]>>;
	/** Whether the app keeps second factors, and logs in with a passkey in a browser. */
	readonly factors?: true;
	/** The issuer's signers are written beside it, with no ledger and no user they are linked to. */
	readonly unlinked?: true;
	readonly dpop?: false;
}

const sceneOver = (ledger: ReturnType<typeof ledgers>, said: Said = {}) => {
	const urls = ledger.users.urls(ledger.base());
	return sceneOf(
		keysArea.part({
			signing: {
				kid: "device",
				alg: "EdDSA",
				privatePem: pem(signing.privateKey, "pkcs8"),
				publicPem: pem(signing.publicKey, "spki"),
			},
		}),
		identityArea.part({
			origin: issuer,
			users: [],
			ledger: {
				verifyUrl: urls.verify,
				subjectUrl: urls.subject,
				upstreamUrl: urls.upstream,
				credential: ledger.users.credential,
			},
			login: { attempts: 100, windowSeconds: 600 },
		}),
		oauthArea.part({
			issuer,
			clients: ["app", "other"].map((id) => ({
				id,
				kind: "confidential" as const,
				method: "client_secret_basic" as const,
				secret,
				grants: [passkeyGrant, assertionGrant, "refresh_token"],
				scopes: ["read"],
			})),
			jwtBearer: {
				issuers: [
					said.unlinked
						? { issuer: phones, alg: "EdDSA", publicPem: pem(aliceOld.key.publicKey, "spki") }
						: {
								issuer: phones,
								linked: { upstream: "phones", keysUrl: ledger.signers.url(ledger.base()) },
							},
				],
			},
			dpop: said.dpop ?? true,
		}),
		codeArea.part({
			refresh: {},
			acr: { values: { phr: [["pop"]], phrh: [["pop", "hwk"]] } },
		}),
		...(said.factors ? [secondFactorArea.part({ mode: "optional" })] : []),
		passkeyArea.part({
			rpId: new URL(issuer).hostname,
			origins: [issuer],
			login: { requests: 1000, windowSeconds: 60, acrValues: true },
			device: {
				issuer: phones,
				...(said.unlinked ? {} : { credential: ledger.signers.credential }),
				...(said.factors ? { readsFactors: true } : { secondFactors: "none" as const }),
				...said.device,
			},
			...(said.factors ? { session: {} } : {}),
		}),
	);
};

/** A JWT the device's key signs about its signer, as the issuer's assertions are. */
const signed = ({ signer, key }: Device, typ: string, claims: Record<string, unknown> = {}) =>
	new SignJWT(claims)
		.setProtectedHeader({ alg: "EdDSA", typ })
		.setIssuer(phones)
		.setSubject(signer)
		.setAudience(issuer)
		.setIssuedAt()
		.setExpirationTime("60s")
		.setJti(randomUUID())
		.sign(key.privateKey);
const deviceProof = (by: Device, claims: Record<string, unknown>) =>
	signed(by, "device-passkey+jwt", claims);

/** The calls of handsets and a browser to one running target. */
function calls(base: () => string) {
	const post = async (path: string, body: object, headers: Record<string, string> = {}) => {
		const res = await fetch(`${base()}${path}`, {
			method: "POST",
			headers: { ...proxied, "content-type": "application/json", ...headers },
			body: JSON.stringify(body),
		});
		return { status: res.status, body: (await res.json()) as Record<string, unknown> };
	};
	const basic = (id: string) => ({
		authorization: `Basic ${Buffer.from(`${id}:${secret}`).toString("base64")}`,
	});
	const dpopBy = async ({ publicKey, privateKey }: Keys) => ({
		dpop: await new SignJWT({ htm: "POST", htu: `${issuer}/oauth/token` })
			.setProtectedHeader({ alg: "EdDSA", typ: "dpop+jwt", jwk: await exportJWK(publicKey) })
			.setIssuedAt()
			.setJti(randomUUID())
			.sign(privateKey),
	});

	/** Options for a registration, asked by a handset's key and, where one is given, an assertion. */
	const registrationOptions = async (
		by: Device,
		used?: { readonly key: Authenticator; readonly options: RequestOptions },
	) => {
		const challenge = used?.options.challenge;
		return post("/oauth/device-passkeys/registration/options", {
			device_proof: await deviceProof(by, {
				purpose: "registration-options",
				...(challenge === undefined ? {} : { challenge }),
			}),
			...(used ? { assertion: used.key.get(used.options, at) } : {}),
		});
	};
	/** Creates a passkey by the options, and sends it with the handset's proof. */
	const registrationVerify = async (by: Device, { body }: Answer) => {
		const options = body.options as CreationOptions;
		const key = softwareAuthenticator();
		const answer = await post("/oauth/device-passkeys/registration/verify", {
			device_proof: await deviceProof(by, {
				purpose: "registration",
				challenge: options.challenge,
			}),
			response: key.create(options, at),
		});
		return { key, answer };
	};
	/** A subject's first passkey, registered on the handset. */
	const registeredOn = async (by: Device) => {
		const offered = await registrationOptions(by);
		expect(offered).toMatchObject({ status: 200, body: { kind: "creation" } });
		const { key, answer } = await registrationVerify(by, offered);
		expect(answer.status, JSON.stringify(answer.body)).toBe(200);
		return key;
	};
	/** A passkey registered in a browser signed in by password. */
	const registeredInBrowser = async (username: string) => {
		const b = browser(base);
		expect((await b.login(username)).status).toBe(200);
		const offered = await b.send("POST", "/oauth/webauthn/registration/options", {}, {}, "json");
		const key = softwareAuthenticator();
		const response = key.create(offered.body as unknown as CreationOptions, at);
		const path = "/oauth/webauthn/registration/verify";
		expect((await b.send("POST", path, { response }, {}, "json")).status).toBe(200);
		return key;
	};
	/** The passkey login, with a handset's proof beside it or none; `over` changes what the proof says and which key DPoP shows. */
	const login = async (
		key: Authenticator,
		by?: Device,
		over: {
			readonly claims?: Record<string, unknown>;
			readonly dpop?: Keys | "none";
			readonly proof?: string;
		} = {},
	) => {
		const asked = await post("/oauth/webauthn/authentication/options", { client_id: "app" });
		const options = asked.body as unknown as RequestOptions;
		const proof = async (from: Device) =>
			over.proof ??
			(await deviceProof(from, {
				purpose: "login",
				challenge: options.challenge,
				client_id: "app",
				...over.claims,
			}));
		const shown = over.dpop ?? by?.key ?? "none";
		return post(
			"/oauth/token",
			{
				grant_type: passkeyGrant,
				assertion: key.get(options, at),
				scope: "read",
				acr_values: "phrh phr",
				...(by ? { device_proof: await proof(by) } : {}),
			},
			{ ...basic("app"), ...(shown === "none" ? {} : await dpopBy(shown)) },
		);
	};
	/** The assertion grant, by what the handset signs. */
	const assertionLogin = async (assertion: string) => {
		const res = await fetch(`${base()}/oauth/token`, {
			method: "POST",
			headers: {
				...proxied,
				...basic("app"),
				"content-type": "application/x-www-form-urlencoded",
			},
			body: new URLSearchParams({ grant_type: assertionGrant, assertion, scope: "read" }),
		});
		return { status: res.status, body: (await res.json()) as Record<string, unknown> };
	};
	return {
		...{ registrationOptions, registrationVerify, registeredOn, registeredInBrowser },
		...{ login, assertionLogin },
	};
}

const claimsOf = (jwt: unknown) =>
	JSON.parse(Buffer.from(String(jwt).split(".")[1] ?? "", "base64url").toString()) as Record<
		string,
		unknown
	>;
/** What a login says of itself: how it was proved, the acr that meets, and whether it can be refreshed. */
const level = ({ status, body }: Answer) => {
	if (status !== 200) return [status, body.error];
	const { amr, acr } = claimsOf(body.access_token);
	return { amr, acr, refreshed: body.refresh_token !== undefined };
};
const deviceBound = { amr: ["pop", "hwk"], acr: "phrh", refreshed: false };
const passkeyAlone = { amr: ["pop"], acr: "phr", refreshed: true };
const refused = [400, "invalid_grant"];

describe.runIf(areaTarget().can("passkey-device-proof"))("a passkey beside a device's key", () => {
	const ledger = ledgers();
	beforeAll(ledger.start);
	afterAll(ledger.stop);
	const s = running(() => sceneOver(ledger));
	const c = calls(() => s.at.base);
	let onOld: Authenticator;
	beforeAll(async () => {
		onOld = await c.registeredOn(aliceOld);
	});

	it("is device-bound where the passkey was registered on that device: hwk, its acr, the device's key, no refresh token", async () => {
		const answer = await c.login(onOld, aliceOld);
		expect(level(answer)).toEqual(deviceBound);
		expect(answer.body.token_type).toBe("DPoP");
		const jkt = await calculateJwkThumbprint(await exportJWK(aliceOld.key.publicKey), "sha256");
		expect(claimsOf(answer.body.access_token)).toMatchObject({ sub: "alice", cnf: { jkt } });
	});

	it("is a passkey's login alone with another device of the subject, with one registered in a browser, and with no proof", async () => {
		expect(level(await c.login(onOld, aliceNew))).toEqual(passkeyAlone);
		const inBrowser = await c.registeredInBrowser("alice");
		expect(level(await c.login(inBrowser, aliceOld))).toEqual(passkeyAlone);
		expect(level(await c.login(onOld))).toEqual(passkeyAlone);
	});

	it("is refused with a proof that does not hold for the request", async () => {
		const another = generateKeyPairSync("ed25519");
		const cases: [string, Device, Parameters<typeof c.login>[2]][] = [
			["no key shown", aliceOld, { dpop: "none" }],
			["another key shown", aliceOld, { dpop: another }],
			["another subject's device", bobs, {}],
			["another challenge", aliceOld, { claims: { challenge: "c".repeat(43) } }],
			["another client", aliceOld, { claims: { client_id: "other" } }],
			["another purpose", aliceOld, { claims: { purpose: "registration" } }],
			["a key its ledger does not hold", { ...aliceOld, key: another }, {}],
		];
		for (const [what, by, over] of cases) {
			expect(level(await c.login(onOld, by, over)), what).toEqual(refused);
		}
	});

	it("takes no assertion as a device proof, and no device proof as an assertion", async () => {
		const claims = { purpose: "login", client_id: "app" };
		const assertion = await signed(aliceOld, "JWT", claims);
		expect(level(await c.login(onOld, aliceOld, { proof: assertion }))).toEqual(refused);
		expect(level(await c.assertionLogin(await deviceProof(aliceOld, claims)))).toEqual(refused);
		// Each of them good where it belongs.
		expect((await c.assertionLogin(assertion)).status).toBe(200);
	});

	it("follows the ledger at each login: a key no longer in hardware, a device revoked, a ledger that cannot answer", async () => {
		ledger.enroll(aliceOld, "software");
		expect(level(await c.login(onOld, aliceOld))).toEqual(passkeyAlone);
		ledger.signers.revoke(aliceOld.signer);
		expect(level(await c.login(onOld, aliceOld))).toEqual(refused);
		ledger.enroll(aliceOld, "hardware");
		ledger.state.instead = { status: 500 };
		const unanswered = await c.login(onOld, aliceOld);
		ledger.state.instead = undefined;
		expect(level(unanswered)).toEqual([503, "temporarily_unavailable"]);
		expect(level(await c.login(onOld, aliceOld))).toEqual(deviceBound);
	});

	it("is registered on a further device by using one the subject holds", async () => {
		const asked = await c.registrationOptions(aliceNew);
		expect(asked).toMatchObject({ status: 200, body: { kind: "assertion" } });
		const options = asked.body.options as RequestOptions;
		const offered = await c.registrationOptions(aliceNew, { key: onOld, options });
		expect(offered).toMatchObject({ status: 200, body: { kind: "creation" } });
		const { key, answer } = await c.registrationVerify(aliceNew, offered);
		expect(answer.status).toBe(200);
		expect(level(await c.login(key, aliceNew))).toEqual(deviceBound);
	});

	it("registers nothing while the ledger cannot answer", async () => {
		const offered = await c.registrationOptions(bobs);
		ledger.state.instead = { status: 500 };
		const options = await c.registrationOptions(bobs);
		const { answer } = await c.registrationVerify(bobs, offered);
		ledger.state.instead = undefined;
		expect([options.status, answer.status]).toEqual([503, 503]);
		// Still a subject with no passkey, whom the device's key alone lets in.
		expect(level(await c.login(await c.registeredOn(bobs), bobs))).toEqual(deviceBound);
	});
});

describe.runIf(areaTarget().can("passkey-device-proof"))(
	"a passkey registered by a device's key, beside second factors",
	() => {
		const ledger = ledgers();
		beforeAll(ledger.start);
		afterAll(ledger.stop);
		const s = running(() => sceneOver(ledger, { factors: true }));
		const c = calls(() => s.at.base);

		it("is refused to a subject holding a second factor", async () => {
			const offered = await c.registrationOptions(bobs);
			expect(offered.status).toBe(200);
			await s.enrol("bob");
			const notAllowed = { status: 403, body: { error: "not_allowed" } };
			expect(await c.registrationOptions(bobs)).toEqual(notAllowed);
			expect((await c.registrationVerify(bobs, offered)).answer).toEqual(notAllowed);
		});

		it("counts as any other at a browser login, a second factor included", async () => {
			const key = await c.registeredOn(aliceOld);
			await s.enrol("alice");
			// A password alone is held; the passkey is let in.
			expect((await s.held("alice")).answer.status).toBe(403);
			const b = browser(() => s.at.base);
			const asked = await b.send("POST", "/session/login/passkey/options", {}, {}, "json");
			const response = key.get(asked.body as unknown as RequestOptions, at);
			const entered = await b.send("POST", "/session/login/passkey", { response }, {}, "json");
			expect(entered).toEqual({ status: 200, body: {} });
		});
	},
);

describe.runIf(areaTarget().can("passkey-device-proof"))("starting with devices' keys", () => {
	const ledger = ledgers();
	beforeAll(ledger.start);
	afterAll(ledger.stop);
	const started = async (said: Said) => {
		const run = await areaTarget().start(sceneOver(ledger, said));
		if (run.kind === "refused") return run.output;
		const written = run.written?.() ?? "";
		await run.stop();
		return { written };
	};

	it.each<[string, Said, RegExp]>([
		[
			"second factors are kept and nothing reads them",
			{ device: { secondFactors: "gated" } },
			/device-passkeys\.second-factors.*device-passkeys-mfa/,
		],
		[
			"none are said to be kept beside what reads them",
			{ factors: true, device: { secondFactors: "none" } },
			/device-passkeys\.second-factors/,
		],
		["the issuer's signers cannot prove", { unlinked: true }, /device-passkeys\.issuers/],
		["no request can show a key", { dpop: false }, /device-passkeys: .*compose dpop/],
	])("is refused where %s", async (_, said, reason) => {
		expect(await started(said)).toMatch(reason);
	});

	it("warns where the app says it keeps no second factors", async () => {
		expect(await started({})).toEqual({
			written: expect.stringContaining("device-passkeys.second_factors_unread"),
		});
	});
});
