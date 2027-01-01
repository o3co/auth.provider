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
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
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
/** A user with two handsets. */
const userOf = (name: string) => ({
	name,
	old: device(`${name}-old`),
	new: device(`${name}-new`),
});
const [alice, bob, carol] = [userOf("alice"), userOf("bob"), userOf("carol")];
const [dave, erin, frank] = [userOf("dave"), userOf("erin"), userOf("frank")];
const everyone = [alice, bob, carol, dave, erin, frank];
const linked = (subject: string, { signer }: Device) => ({
	identifier: signer,
	password,
	subject,
	upstream: { idp: "phones", subject: signer },
});

/** The operator's one ledger: who signs each handset in, and the handsets' keys, each in hardware. */
function ledgers() {
	const users = usersLedger([
		...everyone.map(({ name }) => ({ identifier: name, password })),
		...everyone.flatMap((user) => [linked(user.name, user.old), linked(user.name, user.new)]),
	]);
	const signers = signerKeysLedger(phones);
	const enroll = ({ signer, key }: Device, storage?: string) =>
		signers.enroll(signer, key.publicKey.export({ format: "jwk" }), storage);
	/** What the signers' ledger answers instead, for a scene's while. */
	const state: { instead?: Scripted | undefined } = {};
	/** Every handset as the ledger first knows it. */
	const restore = () => {
		state.instead = undefined;
		for (const user of everyone) {
			enroll(user.old, "hardware");
			enroll(user.new, "hardware");
		}
	};
	restore();
	let fake: Fake | undefined;
	return {
		...{ users, signers, enroll, restore, state },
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
			clients: [
				{
					id: "app",
					kind: "confidential",
					method: "client_secret_basic",
					secret,
					grants: [passkeyGrant, "refresh_token"],
					scopes: ["read"],
				},
				// The client the handsets' assertions are issued for, allowed no passkey login.
				{
					id: "handsets",
					kind: "public",
					method: "none",
					grants: [assertionGrant],
					scopes: ["read"],
					defaultScopes: ["read"],
				},
			],
			jwtBearer: {
				issuers: [
					said.unlinked
						? { issuer: phones, alg: "EdDSA", publicPem: pem(alice.old.key.publicKey, "spki") }
						: {
								issuer: phones,
								linked: {
									upstream: "phones",
									keysUrl: ledger.signers.url(ledger.base()),
									credential: ledger.signers.credential,
								},
								client: "handsets",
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
				...(said.factors ? {} : { secondFactors: "none" as const }),
				...said.device,
			},
			...(said.factors ? { session: {} } : {}),
		}),
	);
};

/** A JWT the device's key signs about its signer, as the issuer's assertions are. */
const signed = ({ signer, key }: Device, typ: string, claims: Record<string, unknown> = {}) => {
	const now = Math.floor(Date.now() / 1000);
	return new SignJWT(claims)
		.setProtectedHeader({ alg: "EdDSA", typ })
		.setIssuer(phones)
		.setSubject(signer)
		.setAudience(issuer)
		.setIssuedAt(now)
		.setExpirationTime(now + 60)
		.setJti(randomUUID())
		.sign(key.privateKey);
};
const proofType = "device-passkey+jwt";
const deviceProof = (by: Device, claims: Record<string, unknown>) => signed(by, proofType, claims);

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
	const appItself = { authorization: `Basic ${Buffer.from(`app:${secret}`).toString("base64")}` };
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
	const registrationVerify = async (
		by: Device,
		{ body }: Answer,
		key = softwareAuthenticator(),
	) => {
		const options = body.options as CreationOptions;
		const answer = await post("/oauth/device-passkeys/registration/verify", {
			device_proof: await deviceProof(by, {
				purpose: "registration",
				challenge: options.challenge,
			}),
			response: key.create(options, at),
		});
		return { key, answer };
	};
	/** Asks a handset to use a passkey the subject holds, as its options answer. */
	const asserting = async (by: Device, key: Authenticator) => {
		const asked = await registrationOptions(by);
		expect(asked).toMatchObject({ status: 200, body: { kind: "assertion" } });
		return { key, options: asked.body.options as RequestOptions };
	};
	/** Removes the passkey used on a handset. */
	const removedFrom = async (by: Device, used: Awaited<ReturnType<typeof asserting>>) =>
		post("/oauth/device-passkeys/removal", {
			device_proof: await deviceProof(by, {
				purpose: "removal",
				challenge: used.options.challenge,
			}),
			assertion: used.key.get(used.options, at),
		});
	/** A subject's first passkey, registered on the handset. */
	const registeredOn = async (by: Device, kept = softwareAuthenticator()) => {
		const offered = await registrationOptions(by);
		expect(offered).toMatchObject({ status: 200, body: { kind: "creation" } });
		const { key, answer } = await registrationVerify(by, offered, kept);
		expect(answer.status, JSON.stringify(answer.body)).toBe(200);
		return key;
	};
	const signedIn = async (username: string) => {
		const b = browser(base);
		expect((await b.login(username)).status).toBe(200);
		return b;
	};
	/** A passkey registered in a browser signed in by password. */
	const registeredInBrowser = async (username: string) => {
		const b = await signedIn(username);
		const offered = await b.send("POST", "/oauth/webauthn/registration/options", {}, {}, "json");
		const key = softwareAuthenticator();
		const response = key.create(offered.body as unknown as CreationOptions, at);
		const path = "/oauth/webauthn/registration/verify";
		expect((await b.send("POST", path, { response }, {}, "json")).status).toBe(200);
		return key;
	};
	/** The passkey login, with a handset's proof beside it or none; `over` changes the proof, and the key DPoP shows. */
	const login = async (
		key: Authenticator,
		by?: Device,
		over: {
			readonly claims?: Record<string, unknown>;
			readonly dpop?: Keys | "none";
			readonly signedBy?: Keys;
			readonly typ?: string;
		} = {},
	) => {
		const asked = await post("/oauth/webauthn/authentication/options", { client_id: "app" });
		const options = asked.body as unknown as RequestOptions;
		const claims = {
			purpose: "login",
			challenge: options.challenge,
			client_id: "app",
			...over.claims,
		};
		const proof = (from: Device) =>
			signed({ ...from, key: over.signedBy ?? from.key }, over.typ ?? proofType, claims);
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
			{ ...appItself, ...(shown === "none" ? {} : await dpopBy(shown)) },
		);
	};
	/** The assertion grant, naming no client, by what the handset signs. */
	const assertionLogin = async (assertion: string) => {
		const res = await fetch(`${base()}/oauth/token`, {
			method: "POST",
			headers: { ...proxied, "content-type": "application/x-www-form-urlencoded" },
			body: new URLSearchParams({ grant_type: assertionGrant, assertion, scope: "read" }),
		});
		return { status: res.status, body: (await res.json()) as Record<string, unknown> };
	};
	return {
		...{ registrationOptions, registrationVerify, registeredOn, asserting, removedFrom },
		...{ signedIn, registeredInBrowser, login, assertionLogin },
	};
}

const claimsOf = (jwt: unknown) =>
	JSON.parse(Buffer.from(String(jwt).split(".")[1] ?? "", "base64url").toString()) as Record<
		string,
		unknown
	>;
/** What a login says of itself: how it was proved, the acr that meets, and whether it can be refreshed; or its refusal, holding no token. */
const level = ({ status, body }: Answer) => {
	if (status !== 200) {
		expect(Object.keys(body).filter((member) => member.endsWith("_token"))).toEqual([]);
		return [status, body.error];
	}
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
	afterEach(ledger.restore);
	let onOld: Authenticator;
	beforeAll(async () => {
		onOld = await c.registeredOn(alice.old);
	});

	it("is device-bound where the passkey was registered on that device: hwk, its acr, the device's key, no refresh token", async () => {
		const answer = await c.login(onOld, alice.old);
		expect(level(answer)).toEqual(deviceBound);
		expect(answer.body.token_type).toBe("DPoP");
		const jkt = await calculateJwkThumbprint(await exportJWK(alice.old.key.publicKey), "sha256");
		expect(claimsOf(answer.body.access_token)).toMatchObject({ sub: "alice", cnf: { jkt } });
	});

	it("is a passkey's login alone with another device of the subject, with one registered in a browser, and with no proof", async () => {
		expect(level(await c.login(onOld, alice.new))).toEqual(passkeyAlone);
		const inBrowser = await c.registeredInBrowser("alice");
		expect(level(await c.login(inBrowser, alice.old))).toEqual(passkeyAlone);
		expect(level(await c.login(onOld))).toEqual(passkeyAlone);
		// The device's key shown, with no proof that it is a device's.
		expect(level(await c.login(onOld, undefined, { dpop: alice.old.key }))).toEqual(passkeyAlone);
	});

	it("is a passkey's login alone where its user was not verified", async () => {
		const key = await c.registeredOn(dave.old, softwareAuthenticator({ userVerified: false }));
		expect(level(await c.login(key, dave.old))).toEqual(passkeyAlone);
	});

	it("is refused with a proof that does not hold for the request", async () => {
		const another = generateKeyPairSync("ed25519");
		const cases: [string, Device, Parameters<typeof c.login>[2]][] = [
			["no key shown", alice.old, { dpop: "none" }],
			["another key shown", alice.old, { dpop: another }],
			["another subject's device", bob.old, {}],
			["another challenge", alice.old, { claims: { challenge: "c".repeat(43) } }],
			["the client its issuer's entry names", alice.old, { claims: { client_id: "handsets" } }],
			["another purpose", alice.old, { claims: { purpose: "registration" } }],
			["a signature by another key", alice.old, { signedBy: another }],
		];
		for (const [what, by, over] of cases) {
			expect(level(await c.login(onOld, by, over)), what).toEqual(refused);
		}
	});

	it("takes no assertion as a device proof, and no device proof as an assertion", async () => {
		// Alike but for the type, each is good where it belongs.
		expect(level(await c.login(onOld, alice.old, { typ: "JWT" }))).toEqual(refused);
		expect(level(await c.login(onOld, alice.old))).toEqual(deviceBound);
		const claims = { purpose: "login", challenge: "c".repeat(43), client_id: "app" };
		expect(level(await c.assertionLogin(await deviceProof(alice.old, claims)))).toEqual(refused);
		expect((await c.assertionLogin(await signed(alice.old, "JWT", claims))).status).toBe(200);
	});

	it("follows the ledger at each login: a key no longer in hardware, a device revoked, a ledger that cannot answer", async () => {
		expect(level(await c.login(onOld, alice.old))).toEqual(deviceBound);
		ledger.enroll(alice.old, "software");
		expect(level(await c.login(onOld, alice.old))).toEqual(passkeyAlone);
		ledger.signers.revoke(alice.old.signer);
		expect(level(await c.login(onOld, alice.old))).toEqual(refused);
		ledger.enroll(alice.old, "hardware");
		ledger.state.instead = { status: 500 };
		const unanswered = await c.login(onOld, alice.old);
		ledger.state.instead = undefined;
		expect(level(unanswered)).toEqual([503, "temporarily_unavailable"]);
		expect(level(await c.login(onOld, alice.old))).toEqual(deviceBound);
	});

	it("is registered on a further device by using one the subject holds, asked for by that device", async () => {
		const first = await c.registeredOn(carol.old);
		const elsewhere = await c.registrationOptions(carol.new, await c.asserting(carol.old, first));
		expect(elsewhere).toEqual({ status: 401, body: { error: "invalid_device_proof" } });
		const offered = await c.registrationOptions(carol.new, await c.asserting(carol.new, first));
		expect(offered).toMatchObject({ status: 200, body: { kind: "creation" } });
		const { key, answer } = await c.registrationVerify(carol.new, offered);
		expect(answer.status).toBe(200);
		expect(level(await c.login(key, carol.new))).toEqual(deviceBound);
	});

	it("moves to a new device: the one synced there is removed in a session, and another registered", async () => {
		const synced = await c.registeredOn(erin.old);
		expect(level(await c.login(synced, erin.new))).toEqual(passkeyAlone);
		const b = await c.signedIn("erin");
		const { body } = await b.send("GET", "/oauth/webauthn/registrations");
		const [held] = body.passkeys as { credentialId: string }[];
		const remove = { id: held?.credentialId };
		const path = "/oauth/webauthn/registrations/remove";
		const removed = await b.send("POST", path, remove, {}, "json");
		expect(removed.status).toBe(200);
		expect(level(await c.login(synced, erin.new))).toEqual(refused);
		expect(level(await c.login(await c.registeredOn(erin.new), erin.new))).toEqual(deviceBound);
	});

	it("moves to a new device with no browser: the one synced there is used to remove it, and another registered", async () => {
		const synced = await c.registeredOn(frank.old);
		const used = await c.asserting(frank.new, synced);
		// Asked for by the new device, it is removed by no other.
		const refusal = { status: 401, body: { error: "invalid_device_proof" } };
		expect(await c.removedFrom(frank.old, used)).toEqual(refusal);
		expect(level(await c.login(synced, frank.new))).toEqual(passkeyAlone);
		const again = await c.asserting(frank.new, synced);
		expect(await c.removedFrom(frank.new, again)).toEqual({ status: 200, body: {} });
		expect(level(await c.login(synced, frank.new))).toEqual(refused);
		expect(level(await c.login(await c.registeredOn(frank.new), frank.new))).toEqual(deviceBound);
	});

	it("registers nothing while the ledger cannot answer", async () => {
		const offered = await c.registrationOptions(bob.old);
		ledger.state.instead = { status: 500 };
		const options = await c.registrationOptions(bob.old);
		const { answer } = await c.registrationVerify(bob.old, offered);
		ledger.state.instead = undefined;
		expect([options.status, answer.status]).toEqual([503, 503]);
		// Still a subject with no passkey, whom the device's key alone lets in.
		expect(level(await c.login(await c.registeredOn(bob.old), bob.old))).toEqual(deviceBound);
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
			const offered = await c.registrationOptions(bob.old);
			expect(offered.status).toBe(200);
			await s.enrol("bob");
			const notAllowed = { status: 403, body: { error: "not_allowed" } };
			expect(await c.registrationOptions(bob.old)).toEqual(notAllowed);
			expect((await c.registrationVerify(bob.old, offered)).answer).toEqual(notAllowed);
		});

		it("is not removed from a device once its subject holds a second factor", async () => {
			const key = await c.registeredOn(carol.old);
			const used = await c.asserting(carol.old, key);
			await s.enrol("carol");
			const notAllowed = { status: 403, body: { error: "not_allowed" } };
			expect(await c.removedFrom(carol.old, used)).toEqual(notAllowed);
			expect((await c.login(key, carol.old)).status).toBe(200);
		});

		it("counts as any other at a browser login, a second factor included", async () => {
			const key = await c.registeredOn(alice.old);
			await s.enrol("alice");
			// A password alone is held for the factor; the passkey is let in, its session past the gate.
			const { answer } = await s.held("alice");
			expect(answer).toMatchObject({ status: 403, body: { transaction: expect.any(String) } });
			const b = browser(() => s.at.base);
			const asked = await b.send("POST", "/session/login/passkey/options", {}, {}, "json");
			const response = key.get(asked.body as unknown as RequestOptions, at);
			const entered = await b.send("POST", "/session/login/passkey", { response }, {}, "json");
			expect(entered).toEqual({ status: 200, body: {} });
			const credentials = "/oauth/webauthn/registration/options";
			expect((await b.send("POST", credentials, {}, {}, "json")).status).toBe(200);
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
		await run.stop();
		return "running";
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

	it("warns where the app says it keeps no second factors, and lets hwk go with no verified user", async () => {
		const run = await areaTarget().start(sceneOver(ledger, { device: { verifiedUser: false } }));
		if (run.kind === "refused") throw new Error(run.output);
		try {
			const c = calls(() => run.baseUrl);
			const key = await c.registeredOn(dave.old, softwareAuthenticator({ userVerified: false }));
			expect(level(await c.login(key, dave.old))).toEqual(deviceBound);
			for (const warned of ["second_factors_unread", "user_verification_not_required"]) {
				expect(run.written?.()).toContain(`device-passkeys.${warned}`);
			}
		} finally {
			await run.stop();
		}
	});
});
