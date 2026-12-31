import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { assemble, BootRefused } from "@mod/kernel";
import { quietRuntime, recordingLog } from "@mod/kernel/testing";
import { afterEach, describe, expect, it } from "vitest";
import { composedConfig, composedModules, issueFor } from "../../../test/composed.ts";
import { revokedInMemory } from "../../../test/revoked.ts";
import { tokens } from "../../contract.ts";

const january = Date.parse("2026-01-01T00:00:00Z");
const until = "2026-01-01T00:30:00Z";
let now = january;
afterEach(() => {
	now = january;
});

const pem = (key: KeyObject) => key.export({ format: "pem", type: "pkcs8" }).toString();
const rsa = pem(generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey);
const pq = pem(generateKeyPairSync("ml-dsa-65").privateKey);
const p384 = pem(generateKeyPairSync("ec", { namedCurve: "P-384" }).privateKey);
const p256 = pem(generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey);
const keys = {
	signing: { kid: "main", alg: "RS256", "private-key": rsa },
	rings: {
		pq: { alg: "ML-DSA-65", signing: { kid: "pq", "private-key": pq } },
		es: { alg: "ES384", signing: { kid: "es", "private-key": p384 } },
	},
};

async function open(settings: object = {}, section: object = keys) {
	const recorded = recordingLog();
	const { module: revoked, place } = revokedInMemory(() => now);
	const app = await assemble({
		modules: [...composedModules, revoked],
		config: {
			...composedConfig(),
			keys: section,
			tokens: { "subject-check": "none", revocation: "denylist", ...settings },
		},
		runtime: quietRuntime({ clock: { now: () => now }, log: recorded.log }),
	});
	const t = app.get(tokens);
	return {
		t,
		place,
		/** Starts and stops once. */
		started: async () => {
			await app.start();
			await app.stop(1000);
		},
		warned: () =>
			recorded.lines().filter(({ event }) => event === "tokens.access_token_also_accepted"),
		issue: async () =>
			(
				await issueFor(t, {
					subject: "alice",
					issuedTo: "app",
					audience: ["https://api.example.com"],
					scope: [],
				})
			).token,
	};
}
const refusalOf = async (settings: object, section?: object) => {
	const refused = await open(settings, section).catch((error: unknown) => error);
	expect(refused).toBeInstanceOf(BootRefused);
	const [refusal, ...more] = (refused as BootRefused).refusals;
	expect(more).toEqual([]);
	return refusal;
};
const algOf = (token: string) =>
	JSON.parse(Buffer.from(token.split(".")[0] ?? "", "base64url").toString()).alg;
const invalid = { kind: "invalid", reason: "signature" };

describe("the algorithms of access tokens", () => {
	it("are the default ring's where none is named, whatever rings stand beside it", async () => {
		const { t, issue, warned } = await open();
		const token = await issue();
		expect(algOf(token)).toBe("RS256");
		expect((await t.verifyAccess(token)).kind).toBe("valid");
		const byPq = await (await open({ "access-token-alg": "ML-DSA-65" })).issue();
		expect(await t.verifyAccess(byPq)).toEqual(invalid);
		expect(warned()).toEqual([]);
	});

	it("are the one named alone: it signs, and no other ring's token is taken, the default's among them", async () => {
		const { t, issue, warned } = await open({ "access-token-alg": "ML-DSA-65" });
		const token = await issue();
		expect(algOf(token)).toBe("ML-DSA-65");
		expect((await t.verifyAccess(token)).kind).toBe("valid");
		for (const settings of [{}, { "access-token-alg": "ES384" }]) {
			expect(await t.verifyAccess(await (await open(settings)).issue())).toEqual(invalid);
		}
		expect(warned()).toEqual([]);
	});

	it("take another until the time written, and nothing from then on, as revocation does too", async () => {
		const { t, place } = await open({
			"access-token-alg": "ML-DSA-65",
			"access-token-also-accepted": [{ alg: "RS256", "expires-at": until }],
		});
		const old = await (await open()).issue();
		const third = await (await open({ "access-token-alg": "ES384" })).issue();
		now = Date.parse(until) - 1;
		expect((await t.verifyAccess(old)).kind).toBe("valid");
		expect(await t.issuedToOf(old)).toEqual({ kind: "issued", issuedTo: "app" });
		const refusesAll = async (token: string) => {
			expect(await t.verifyAccess(token)).toEqual(invalid);
			expect(await t.issuedToOf(token)).toEqual({ kind: "invalid" });
			expect(await t.revokeAccess(token)).toEqual({ kind: "invalid" });
		};
		await refusesAll(third);
		now += 1;
		await refusesAll(old);
		expect(place.asked.filter(([what]) => what === "save")).toEqual([]);
	});

	it("take several at once, each until its own time, while the one named signs", async () => {
		const { t, issue } = await open({
			"access-token-alg": "ML-DSA-65",
			"access-token-also-accepted": [
				{ alg: "RS256", "expires-at": until },
				{ alg: "ES384", "expires-at": "2026-01-01T01:20:00+01:00" },
			],
		});
		const byMain = await (await open()).issue();
		const byEs = await (await open({ "access-token-alg": "ES384" })).issue();
		expect(algOf(await issue())).toBe("ML-DSA-65");
		const kinds = async () => [
			(await t.verifyAccess(byMain)).kind,
			(await t.verifyAccess(byEs)).kind,
		];
		expect(await kinds()).toEqual(["valid", "valid"]);
		now = Date.parse("2026-01-01T00:20:00Z");
		expect(await kinds()).toEqual(["valid", "invalid"]);
		now = Date.parse(until);
		expect(await kinds()).toEqual(["invalid", "invalid"]);
	});

	it("leave out the default ring's past and next keys of another algorithm once one is named", async () => {
		const spare = pem(generateKeyPairSync("ed25519").privateKey);
		const section = {
			...keys,
			next: { kid: "n", alg: "EdDSA", "public-key": spare },
			previous: [
				{ kid: "p", alg: "ES256", "public-key": p256, "expires-at": "2027-01-01T00:00:00Z" },
			],
		};
		const signedBy = async (kid: string, alg: string, key: string) =>
			(await open({}, { signing: { kid, alg, "private-key": key } })).issue();
		const tokensOfOthers = [
			await signedBy("n", "EdDSA", spare),
			await signedBy("p", "ES256", p256),
		];
		const unset = (await open({}, section)).t;
		const named = (await open({ "access-token-alg": "RS256" }, section)).t;
		for (const token of tokensOfOthers) {
			expect((await unset.verifyAccess(token)).kind).toBe("valid");
			expect(await named.verifyAccess(token)).toEqual(invalid);
		}
	});

	it("warn at each start of another still taken, and no more once its time has come", async () => {
		const settings = {
			"access-token-alg": "ML-DSA-65",
			"access-token-also-accepted": [
				{ alg: "RS256", "expires-at": until },
				{ alg: "ES384", "expires-at": "2025-12-31T00:00:00Z" },
			],
		};
		const early = await open(settings);
		expect(early.warned()).toEqual([]);
		await early.started();
		expect(early.warned()).toMatchObject([{ level: "warn", fields: { alg: "RS256", until } }]);
		const late = await open(settings);
		now = Date.parse(until);
		await late.started();
		expect(late.warned()).toEqual([]);
	});

	it("refuse boot where no current key signs with the one named, a next or past key of it or not", async () => {
		const next = { kid: "n", alg: "ES384", "public-key": p384 };
		const past = { ...next, kid: "p", "expires-at": "2027-01-01T00:00:00Z" };
		for (const more of [{}, { next }, { previous: [past] }]) {
			const refusal = await refusalOf(
				{ "access-token-alg": "ES384" },
				{ signing: keys.signing, ...more },
			);
			expect(refusal?.where).toBe("tokens.access-token-alg");
			expect(refusal?.reason).not.toMatch(/ES384|RS256/);
		}
	});

	it("refuse boot on another that no key written has, its time past or not, and take a past key's", async () => {
		const also = (alg: string, at = until) => ({
			"access-token-alg": "RS256",
			"access-token-also-accepted": [{ alg, "expires-at": at }],
		});
		for (const at of [until, "2020-01-01T00:00:00Z"]) {
			const refusal = await refusalOf(also("ML-DSA-87", at));
			expect(refusal?.where).toBe("tokens.access-token-also-accepted.0.alg");
			expect(refusal?.reason).not.toContain("ML-DSA");
		}
		const previous = [
			{ kid: "p", alg: "ES384", "public-key": p384, "expires-at": "2020-01-01T00:00:00Z" },
		];
		await open(also("ES384"), { signing: keys.signing, previous });
	});

	it("refuse boot on others beside none named, and on one named twice", async () => {
		const entry = (alg: string) => ({ alg, "expires-at": until });
		for (const settings of [
			{ "access-token-also-accepted": [entry("RS256")] },
			{ "access-token-alg": "RS256", "access-token-also-accepted": [entry("RS256")] },
			{
				"access-token-alg": "RS256",
				"access-token-also-accepted": [entry("ES384"), entry("ES384")],
			},
		]) {
			expect((await refusalOf(settings))?.where).toBe("tokens.access-token-also-accepted");
		}
	});

	it("refuse boot on another without its time, or with one that is no time", async () => {
		for (const more of [{}, { "expires-at": "soon" }]) {
			const refusal = await refusalOf({
				"access-token-alg": "ML-DSA-65",
				"access-token-also-accepted": [{ alg: "RS256", ...more }],
			});
			expect(refusal?.where).toBe("tokens.access-token-also-accepted.0.expires-at");
		}
	});
});
