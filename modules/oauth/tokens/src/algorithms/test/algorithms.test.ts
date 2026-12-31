import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { assemble, BootRefused } from "@mod/kernel";
import { quietRuntime, recordingLog } from "@mod/kernel/testing";
import { afterEach, describe, expect, it } from "vitest";
import { composedConfig, composedModules, issueFor } from "../../../test/composed.ts";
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
const keys = {
	signing: { kid: "main", alg: "RS256", "private-key": rsa },
	rings: {
		pq: { alg: "ML-DSA-65", signing: { kid: "pq", "private-key": pq } },
		es: { alg: "ES384", signing: { kid: "es", "private-key": p384 } },
	},
};

async function open(settings: object = {}, section: object = keys) {
	const recorded = recordingLog();
	const app = await assemble({
		modules: composedModules,
		config: {
			...composedConfig(),
			keys: section,
			tokens: { "subject-check": "none", revocation: "unsupported", ...settings },
		},
		runtime: quietRuntime({ clock: { now: () => now }, log: recorded.log }),
	});
	const t = app.get(tokens);
	return {
		t,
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
		const { t } = await open({
			"access-token-alg": "ML-DSA-65",
			"access-token-also-accepted": [{ alg: "RS256", "expires-at": until }],
		});
		const old = await (await open()).issue();
		const third = await (await open({ "access-token-alg": "ES384" })).issue();
		now = Date.parse(until) - 1;
		expect((await t.verifyAccess(old)).kind).toBe("valid");
		expect(await t.issuedToOf(old)).toEqual({ kind: "issued", issuedTo: "app" });
		expect(await t.verifyAccess(third)).toEqual(invalid);
		now += 1;
		expect(await t.verifyAccess(old)).toEqual(invalid);
		expect(await t.issuedToOf(old)).toEqual({ kind: "invalid" });
	});

	it("warn at each start of another still taken, and no more once its time has come", async () => {
		const settings = {
			"access-token-alg": "ML-DSA-65",
			"access-token-also-accepted": [
				{ alg: "RS256", "expires-at": until },
				{ alg: "ES384", "expires-at": "2025-12-31T00:00:00Z" },
			],
		};
		expect((await open(settings)).warned()).toMatchObject([
			{ level: "warn", fields: { alg: "RS256", until } },
		]);
		now = Date.parse(until);
		expect((await open(settings)).warned()).toEqual([]);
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
