import { generateKeyPairSync, randomBytes } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import clientAllowanceModule from "@mod/client-allowance/module";
import { allowancesFor } from "@mod/client-allowance/testing";
import clientsModule from "@mod/clients/module";
import { clientsConfig, confidentialClient } from "@mod/clients/testing";
import externalJwtModule from "@mod/external-jwt/module";
import http from "@mod/http/module";
import { httpConfig } from "@mod/http/testing";
import httpServer from "@mod/http-server/module";
import issuerModule from "@mod/issuer/module";
import { issuerConfig } from "@mod/issuer/testing";
import { type SignerKeys, signerKeys, spentAssertions } from "@mod/jwt-bearer";
import jwtBearer from "@mod/jwt-bearer/module";
import {
	assemble,
	BootRefused,
	contract,
	defineModule,
	isUnavailable,
	kernelConfig,
} from "@mod/kernel";
import { quietRuntime, recordingLog, takesUnused } from "@mod/kernel/testing";
import { outbound } from "@mod/outbound";
import outboundModule from "@mod/outbound/module";
import { credentialPolicy, credentialRefusalText, outboundRefusals } from "@mod/outbound-policy";
import { memoryRecords } from "@mod/records/testing";
import secretHashModule from "@mod/secret-hash/module";
import senderBindingModule from "@mod/sender-binding/module";
import { simulatedStore } from "@mod/store/testing";
import { subjectRevocationStandIn } from "@mod/subject-revocation/testing";
import { tlsOptionsForTests } from "@mod/tls-options/testing";
import { tokenEndpointLocation } from "@mod/token-endpoint";
import { grantCaller, grantCalls } from "@mod/token-endpoint/testing";
import { tokensStandIn } from "@mod/tokens/testing";
import { SignJWT } from "jose";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import signerKeysHttp from "../src/module.ts";
import { signerKeysLedger } from "../src/testing.ts";

const credential = randomBytes(32).toString("hex");
const fixedIss = "https://devices.example";
const device = generateKeyPairSync("ed25519");
const deviceJwk = { ...device.publicKey.export({ format: "jwk" }), alg: "EdDSA" };

interface Asked {
	readonly method: string;
	readonly path: string;
	readonly headers: Readonly<Record<string, string | string[] | undefined>>;
	readonly body: string;
}
interface Answer {
	readonly status: number;
	readonly json?: unknown;
	readonly text?: string;
	readonly headers?: Readonly<Record<string, string>>;
}
/** The ledger: the device's key for `dev-1`, and `dev-gone` revoked; no one else. */
function deviceLedger(asked: Asked): Answer {
	const { subject } = JSON.parse(asked.body);
	if (subject === "dev-gone") return { status: 410 };
	return subject === "dev-1" ? { status: 200, json: { keys: [deviceJwk] } } : { status: 404 };
}

let script: (asked: Asked) => Answer = deviceLedger;
const received: Asked[] = [];
const server = createServer((req, res) => {
	let body = "";
	req.on("data", (chunk: Buffer) => {
		body += chunk;
	});
	req.on("end", () => {
		const asked = { method: req.method ?? "", path: req.url ?? "", headers: req.headers, body };
		received.push(asked);
		const answer = script(asked);
		res.writeHead(answer.status, {
			...(answer.json === undefined ? {} : { "content-type": "application/json" }),
			...answer.headers,
		});
		res.end(answer.json === undefined ? (answer.text ?? "") : JSON.stringify(answer.json));
	});
});
let pair = "";
beforeAll(async () => {
	await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
	pair = `127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => new Promise<void>((done) => server.close(() => done())));
beforeEach(() => {
	script = deviceLedger;
	received.length = 0;
});

const keysUrl = () => `http://${pair}/ledger/keys`;
const settings = (more: Record<string, unknown> = {}) => ({
	issuer: fixedIss,
	"keys-url": keysUrl(),
	credential,
	...more,
});
const collected = contract<readonly SignerKeys[]>("test.signer-keys");
const collector = defineModule(
	{ name: "test-collector", replicaSafe: true, takes: [signerKeys] },
	(m) => [m.provide(collected).by((c) => c.collect(signerKeys))],
);
async function open(section: unknown = settings(), allow = ["127.0.0.1"]) {
	const logged = recordingLog();
	const app = await assemble({
		modules: [outboundModule, tlsOptionsForTests, signerKeysHttp, collector],
		config: {
			...kernelConfig(),
			outbound: { allow, "plain-loopback": [pair] },
			"signer-keys-http": section,
		},
		runtime: quietRuntime({ log: logged.log }),
	});
	const [keys] = app.get(collected);
	if (!keys) throw new Error("no signer keys contributed");
	// What the keys log once booted: outbound's start warnings (its plain-loopback pair) come before.
	const from = logged.lines().length;
	return { keys, logged: { lines: () => logged.lines().slice(from) } };
}

/** jwt-bearer's spent assertions on records' stand-in, as a wiring would keep them. */
const spent = defineModule({ name: "spent-assertions", replicaSafe: false, takes: [] }, (m) => [
	m.provide(spentAssertions).by((c) => {
		const stand = memoryRecords<true>(c.clock.now, { shards: 1, perShard: 1 });
		return {
			save: (name: string, lifetimeMs: number) => stand.records.create(name, true, lifetimeMs),
		};
	}),
]);

describe("signer-keys-http", () => {
	it("posts the issuer, the subject and the kid to keys-url as written, with the credential", async () => {
		const { keys } = await open(settings({ "keys-url": `${keysUrl()}?realm=a` }));
		expect(keys.issuer).toBe(fixedIss);
		await keys.keysOf({ subject: "dev-1", kid: "k1" });
		await keys.keysOf({ subject: "dev-1" });
		expect(received.map((r) => [r.method, r.path])).toEqual([
			["POST", "/ledger/keys?realm=a"],
			["POST", "/ledger/keys?realm=a"],
		]);
		expect(received[0]?.headers).toMatchObject({
			authorization: `Bearer ${credential}`,
			accept: "application/json",
			"content-type": "application/json",
		});
		expect(received.map((r) => JSON.parse(r.body))).toEqual([
			{ issuer: fixedIss, subject: "dev-1", kid: "k1" },
			{ issuer: fixedIss, subject: "dev-1" },
		]);
	});

	it("hands over the public keys with the grant's algorithms where none are named, asking on every call", async () => {
		const { keys, logged } = await open();
		expect(await keys.keysOf({ subject: "dev-1" })).toEqual({
			kind: "keys",
			keys: [deviceJwk],
			algorithms: ["EdDSA", "ES256", "RS256"],
		});
		// A key holding any member but its type's public ones and those describing it is never handed on.
		const held = [
			{ ...deviceJwk, d: "secret" },
			{ ...deviceJwk, priv: "secret" },
			{ ...deviceJwk, x: 5 },
		];
		script = () => ({
			status: 200,
			json: { keys: [...held, deviceJwk], algorithms: ["EdDSA"] },
		});
		expect(await keys.keysOf({ subject: "dev-1" })).toEqual({
			kind: "keys",
			keys: [deviceJwk],
			algorithms: ["EdDSA"],
		});
		expect(received).toHaveLength(2);
		// Any algorithm there is to take is handed on as named; the grant takes those its issuer does.
		script = () => ({ status: 200, json: { keys: [deviceJwk], algorithms: ["PS256", "RS384"] } });
		expect(await keys.keysOf({ subject: "dev-1" })).toMatchObject({
			algorithms: ["PS256", "RS384"],
		});
		// The ledger answers each signer's own keys alone, as its card says it does.
		expect(keys.perSigner).toBe(true);
		// The keys left out are counted in one warning, telling nothing they held.
		const lines = logged.lines().map((line) => [line.event, line.fields]);
		expect(lines).toEqual([["signer-keys-http.keys_dropped", { count: 3 }]]);
		expect(JSON.stringify(logged.lines())).not.toContain("secret");
	});

	it("says the keys are in hardware only where the answer's storage says so in its one word", async () => {
		const { keys, logged } = await open();
		const answered = async (more: Record<string, unknown>) => {
			script = () => ({ status: 200, json: { keys: [deviceJwk], ...more } });
			return keys.keysOf({ subject: "dev-1" });
		};
		expect(await answered({ storage: "hardware" })).toMatchObject({ hardware: true });
		for (const storage of [undefined, "software", "Hardware", "hardware ", ""]) {
			expect(await answered({ storage }), storage).not.toHaveProperty("hardware");
		}
		expect(logged.lines()).toEqual([]);
	});

	it("answers none to a 404, a 410, or a 200 that names no key, unlogged", async () => {
		const { keys, logged } = await open();
		expect(await keys.keysOf({ subject: "dev-nobody" })).toEqual({ kind: "none" });
		expect(await keys.keysOf({ subject: "dev-gone" })).toEqual({ kind: "none" });
		script = () => ({ status: 200, json: { keys: [] } });
		expect(await keys.keysOf({ subject: "dev-1" })).toEqual({ kind: "none" });
		expect(logged.lines()).toEqual([]);
	});

	it("answers unavailable to anything else, a key set of private keys alone or an unknown algorithm included, logging nothing sent", async () => {
		const { keys, logged } = await open();
		const answers: Answer[] = [
			{ status: 401 },
			{ status: 403, headers: { "www-authenticate": "Bearer" } },
			{ status: 500 },
			{ status: 201, json: { keys: [deviceJwk] } },
			{ status: 302, headers: { location: `http://${pair}/ledger/elsewhere` } },
			{ status: 200, json: { keys: [{ ...deviceJwk, d: "secret-1" }] } },
			{ status: 200, json: { keys: [deviceJwk], algorithms: ["HS256"] } },
			{ status: 200, json: { keys: [deviceJwk], storage: true } },
			{ status: 200, json: { keys: [deviceJwk], storage: null } },
			{ status: 200, json: ["secret-2"] },
			{ status: 200, text: "secret-3" },
		];
		for (const answer of answers) {
			script = () => answer;
			await expect(keys.keysOf({ subject: "dev-1" }), JSON.stringify(answer)).rejects.toSatisfy(
				isUnavailable,
			);
		}
		expect(received.map((r) => r.path).filter((p) => p !== "/ledger/keys")).toEqual([]);
		const fields = logged.lines().map((line) => [line.event, line.fields]);
		expect(fields).toContainEqual(["signer-keys-http.ledger_failed", { status: 500 }]);
		expect(fields).toContainEqual(["signer-keys-http.ledger_failed", { reason: "malformed" }]);
		expect(JSON.stringify(logged.lines())).not.toContain("secret");
	});

	it("refuses to start without an issuer or keys-url, or on a keys-url outbound's policy refuses", async () => {
		for (const [section, where] of [
			[{ "keys-url": keysUrl() }, "signer-keys-http.issuer"],
			[{ issuer: fixedIss }, "signer-keys-http.keys-url"],
			[settings({ "keys-url": "https://ledger.example/keys" }), "signer-keys-http.keys-url"],
			[settings({ credential: "short" }), "signer-keys-http.credential"],
			[settings({ credential: `REPLACE-${"x".repeat(60)}` }), "signer-keys-http.credential"],
		] as const) {
			const error = await open(section).then(
				() => undefined,
				(e: unknown) => e,
			);
			expect(error, JSON.stringify(section)).toBeInstanceOf(BootRefused);
			const refusals = (error as BootRefused).refusals;
			expect(refusals.map((r) => r.where)).toEqual([where]);
			expect(JSON.stringify(refusals)).not.toContain(credential);
		}
	});
});

it("says which of outbound's keys lets a keys-url it refuses through, naming no value", async () => {
	const error = await open(settings({ "keys-url": "https://ledger.example/keys" })).catch(
		(e: unknown) => e,
	);
	expect((error as BootRefused).refusals).toEqual([
		{
			where: "signer-keys-http.keys-url",
			reason:
				"outbound's destination policy refuses it: not-allowed: name the host in outbound.allow, or set outbound.allow-any-public",
		},
	]);
});

it("says why its credential may not go to keys-url in outbound-policy's words", async () => {
	const standIn = defineModule({ name: "outbound", replicaSafe: true, takes: [] }, (m) => [
		m.provide(outbound).by(() => ({
			fetch: async () => {
				throw new Error("never sent");
			},
		})),
		m.provide(outboundRefusals).by(() => ({ explained: () => undefined })),
		m.provide(credentialPolicy).by(() => ({ refusalOf: () => "scheme" as const })),
	]);
	const error = await assemble({
		modules: [standIn, signerKeysHttp, collector],
		config: { ...kernelConfig(), "signer-keys-http": settings() },
		runtime: quietRuntime(),
	}).catch((e: unknown) => e);
	expect((error as BootRefused).refusals).toEqual([
		{ where: "signer-keys-http.credential", reason: credentialRefusalText("scheme") },
	]);
});

it("takes outbound's credential policy only with a credential, its takes naming it either way", async () => {
	const unused = async (section: unknown) =>
		(
			await takesUnused({
				modules: [outboundModule, tlsOptionsForTests, signerKeysHttp, collector],
				config: {
					...kernelConfig(),
					outbound: { allow: ["127.0.0.1"], "plain-loopback": [pair] },
					"signer-keys-http": section,
				},
				runtime: quietRuntime(),
			})
		)["signer-keys-http"];
	expect(await unused(settings())).toBeUndefined();
	// The takes are static: outbound provides the policy beside the refusals the module always
	// takes, so wherever it boots the policy is there, and without a credential it is left untaken.
	const { credential: _, ...bare } = settings();
	expect(await unused(bare)).toEqual(["outbound.credentials"]);
});

describe("the fake ledger of ./testing", () => {
	let ledger = signerKeysLedger(fixedIss);
	const at = (more: Record<string, unknown> = {}) =>
		open(
			settings({
				"keys-url": ledger.url(`http://${pair}`),
				credential: ledger.credential,
				...more,
			}),
		);
	beforeEach(() => {
		ledger = signerKeysLedger(fixedIss);
		script = (asked) => ledger.answer(asked) ?? { status: 599 };
	});
	const answered = (body: string) =>
		ledger.answer({
			method: "POST",
			path: new URL(ledger.url("http://ledger")).pathname,
			headers: { authorization: `Bearer ${ledger.credential}` },
			body,
		});

	it("answers a signer's one key as enrolled, its storage where told, and none once revoked", async () => {
		const { keys } = await at();
		const asked = () => keys.keysOf({ subject: "phone" });
		ledger.enroll("phone", deviceJwk);
		const answer = { kind: "keys", keys: [deviceJwk], algorithms: ["EdDSA", "ES256", "RS256"] };
		expect(await asked()).toEqual(answer);
		ledger.enroll("phone", deviceJwk, "hardware");
		expect(await asked()).toEqual({ ...answer, hardware: true });
		expect(await keys.keysOf({ subject: "another" })).toEqual({ kind: "none" });
		ledger.revoke("phone");
		expect(await asked()).toEqual({ kind: "none" });
		// Not known and revoked, which the module reads as one.
		const call = (subject: string) => answered(JSON.stringify({ issuer: fixedIss, subject }));
		expect([call("another"), call("phone")]).toEqual([{ status: 404 }, { status: 410 }]);
	});

	it("is unavailable to a wrong set-up: another credential, another issuer or another path", async () => {
		ledger.enroll("phone", deviceJwk);
		for (const [wrong, status] of [
			[{ credential }, 401],
			[{ issuer: "https://others.example" }, 400],
			[{ "keys-url": keysUrl() }, 599],
		] as const) {
			const { keys, logged } = await at(wrong);
			const failure = await keys.keysOf({ subject: "phone" }).catch((e) => e);
			expect(isUnavailable(failure), String(status)).toBe(true);
			expect(logged.lines().at(-1)).toMatchObject({ fields: { status } });
		}
	});

	it("refuses a call this module does not send, and a key another signer holds", () => {
		ledger.enroll("phone", deviceJwk);
		const named = { issuer: fixedIss, subject: "phone" };
		expect(answered(JSON.stringify({ ...named, kid: "k-1" }))?.status).toBe(200);
		for (const body of ["", "null", '{"subject":"phone"}', JSON.stringify({ issuer: fixedIss })]) {
			expect(answered(body), body).toEqual({ status: 400 });
		}
		expect(answered(JSON.stringify({ ...named, kid: 1 }))).toEqual({ status: 400 });
		expect(() => ledger.enroll("tablet", { ...deviceJwk, kid: "other" })).toThrow();
	});
});

describe("signer-keys-http under jwt-bearer", () => {
	const issuer = "https://as.example";
	const grantType = "urn:ietf:params:oauth:grant-type:jwt-bearer";
	async function serve(entry: Record<string, unknown> = {}) {
		const location = defineModule(
			{ name: "token-endpoint-location", replicaSafe: true, takes: [] },
			(m) => [m.provide(tokenEndpointLocation).by(() => ({ url: `${issuer}/oauth/token` }))],
		);
		const app = await assemble({
			modules: [
				location,
				http,
				httpServer,
				tokensStandIn(),
				issuerModule,
				clientsModule,
				secretHashModule,
				senderBindingModule,
				grantCaller,
				clientAllowanceModule,
				outboundModule,
				tlsOptionsForTests,
				externalJwtModule,
				simulatedStore().module,
				subjectRevocationStandIn,
				jwtBearer,
				spent,
				signerKeysHttp,
			],
			config: {
				...kernelConfig(),
				...httpConfig({ "public-origin": new URL(issuer).origin }),
				...issuerConfig({ url: issuer }),
				outbound: { allow: ["127.0.0.1"], "plain-loopback": [pair] },
				...clientsConfig([
					confidentialClient({
						id: "app",
						sections: allowancesFor({
							grants: [grantType],
							scopes: ["read"],
							"default-scopes": ["read"],
						}),
					}),
				]),
				"jwt-bearer": {
					issuers: [
						{
							issuer: fixedIss,
							subject: "as-is",
							"sender-proves-signer-key": false,
							...entry,
						},
					],
				},
				"signer-keys-http": settings(),
			},
			runtime: quietRuntime(),
		});
		return (assertion: string) =>
			app.get(grantCalls).call(grantType, "app", { grant_type: grantType, assertion });
	}
	const assertion = (sub: string, alg = "EdDSA", key = device.privateKey) =>
		new SignJWT({ jti: `j-${Math.random()}`, iss: fixedIss, sub, aud: issuer })
			.setProtectedHeader({ alg })
			.setExpirationTime("2m")
			.sign(key);

	it("issues for an ML-DSA key of the ledger's where its answer and the issuer's entry both name the algorithm", async () => {
		const pq = generateKeyPairSync("ml-dsa-65");
		const answered = (more: object) => () => ({
			status: 200,
			json: { keys: [pq.publicKey.export({ format: "jwk" })], ...more },
		});
		const signed = () => assertion("dev-1", "ML-DSA-65", pq.privateKey);
		const named = await serve({ algorithms: ["EdDSA", "ML-DSA-65"] });
		script = answered({ algorithms: ["ML-DSA-65"] });
		expect((await named(await signed())).kind).toBe("issued");
		script = answered({});
		expect((await named(await signed())).kind).toBe("error");
		script = answered({ algorithms: ["ML-DSA-65"] });
		expect((await (await serve())(await signed())).kind).toBe("error");
	});

	it("issues for an assertion the ledger's key for its subject verifies, and refuses it once the device is revoked", async () => {
		const grant = await serve();
		expect((await grant(await assertion("dev-1"))).kind).toBe("issued");
		expect(await grant(await assertion("dev-gone"))).toMatchObject({
			kind: "error",
			error: "invalid_grant",
		});
	});
});
