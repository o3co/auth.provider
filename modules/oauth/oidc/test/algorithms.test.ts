import { generateKeyPairSync, type KeyObject, randomBytes } from "node:crypto";
import { clients } from "@mod/clients";
import clientsModule from "@mod/clients/module";
import { clientsConfig, publicClient } from "@mod/clients/testing";
import { BootRefused } from "@mod/kernel";
import { quietRuntime, recordingLog } from "@mod/kernel/testing";
import { keys } from "@mod/keys";
import { describe, expect, it } from "vitest";
import { idTokenAlgOf, idTokenHints } from "../src/contract.ts";
import { booted, clientOf, makers, published, readers } from "./parts.ts";

const pem = (key: KeyObject, type: "pkcs8" | "spki" = "pkcs8") =>
	key.export({ format: "pem", type }).toString();
const made = {
	rsa: generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey,
	pq: generateKeyPairSync("ml-dsa-65").privateKey,
	p384: generateKeyPairSync("ec", { namedCurve: "P-384" }).privateKey,
};
const ed25519 = generateKeyPairSync("ed25519").privateKey;
const ring = (alg: string, kid: string, key: KeyObject) => ({
	alg,
	signing: { kid, "private-key": pem(key) },
});
const rings = { pq: ring("ML-DSA-65", "pq", made.pq), es: ring("ES384", "es", made.p384) };
const rsa = { signing: { kid: "main", alg: "RS256", "private-key": pem(made.rsa) }, rings };
const hmac = {
	signing: { kid: "h", alg: "HS256", secret: randomBytes(32).toString("hex") },
	rings,
};

async function open(
	oidc: Record<string, unknown>,
	section: Record<string, unknown> = rsa,
	registered: readonly unknown[] = [],
) {
	const recorded = recordingLog();
	const app = await booted({
		runtime: quietRuntime({ log: recorded.log }),
		more: [clientsModule],
		config: { ...clientsConfig(registered as never), keys: section, oidc },
	});
	const [maker] = app.get(makers);
	if (!maker) throw new Error("no maker");
	return {
		app,
		check: app.get(idTokenHints).check,
		/** authorize's reading of a hint. */
		read: async (hint: string) => (await app.get(readers)[0]?.read(hint))?.kind,
		warned: () => recorded.lines().filter((line) => line.level === "warn"),
		/** An ID token for a client naming this algorithm, or none. */
		tokenFor: (alg?: string) =>
			maker.make({
				subject: "a",
				clientId: "c",
				client: clientOf("c", alg),
				authenticatedAt: 0,
				amr: [],
				scope: ["openid"],
				session: "s",
				redemption: "r-test",
			}),
	};
}
const refusalsOf = async (...given: Parameters<typeof open>) => {
	const refused = await open(...given).catch((error: unknown) => error);
	expect(refused).toBeInstanceOf(BootRefused);
	return (refused as BootRefused).refusals;
};
const algOf = (token: string) =>
	JSON.parse(Buffer.from(token.split(".")[0] ?? "", "base64url").toString()).alg;
const listed = { "id-token-algorithms": ["RS256", "ML-DSA-65"] };

describe("several algorithms of ID tokens, the operator's list", () => {
	it("sign each client's with the one it names, and id-token-alg where it names none", async () => {
		const { app, tokenFor, warned } = await open(listed);
		expect(algOf(await tokenFor())).toBe("RS256");
		expect(algOf(await tokenFor("ML-DSA-65"))).toBe("ML-DSA-65");
		expect(app.get(idTokenAlgOf)(clientOf("c", "ML-DSA-65"))).toBe("ML-DSA-65");
		expect(app.get(idTokenAlgOf)(clientOf("c"))).toBe("RS256");
		const other = await open({ ...listed, "id-token-alg": "ML-DSA-65" });
		expect(algOf(await other.tokenFor())).toBe("ML-DSA-65");
		expect(algOf(await other.tokenFor("RS256"))).toBe("RS256");
		expect(warned()).toEqual([]);
	});

	it("sign a registered client's with the one its record names, as clients reads it", async () => {
		const naming = publicClient({ id: "pq", sections: { oidc: { "id-token-alg": "ML-DSA-65" } } });
		const { app } = await open(listed, rsa, [naming, publicClient({ id: "none" })]);
		for (const [id, alg] of [
			["pq", "ML-DSA-65"],
			["none", "RS256"],
		] as const) {
			const client = await app.get(clients).find(id);
			if (!client) throw new Error("no such client");
			expect(app.get(idTokenAlgOf)(client), id).toBe(alg);
		}
	});

	it("are what the metadata lists, and no ring beside them", async () => {
		const supported = (app: Awaited<ReturnType<typeof open>>["app"]) =>
			app.get(published).find((i) => i.name === "id_token_signing_alg_values_supported")?.value;
		expect(supported((await open(listed)).app)).toEqual(["RS256", "ML-DSA-65"]);
		expect(supported((await open({})).app)).toEqual(["RS256"]);
	});

	it("are what a client's record may name; without the list, id-token-alg alone", async () => {
		const naming = (alg: string) => ({
			id: "https://rp.example/client",
			kind: "public" as const,
			method: "none",
			sections: { oidc: { "id-token-alg": alg } },
		});
		const refused = [{ path: "sections.oidc.id-token-alg" }];
		const { app } = await open(listed);
		expect(await app.get(clients).checkRecord(naming("ML-DSA-65"))).toBeUndefined();
		expect(await app.get(clients).checkRecord(naming("ES384"))).toEqual(refused);
		const alone = (await open({})).app;
		expect(await alone.get(clients).checkRecord(naming("ML-DSA-65"))).toEqual(refused);
		const registered = publicClient({
			id: "the-client",
			sections: { oidc: { "id-token-alg": "ES384" } },
		});
		expect(await refusalsOf(listed, rsa, [registered])).toMatchObject([
			{
				where: "clients.registered.0.sections.oidc.id-token-alg",
				reason: "no algorithm of oidc.id-token-algorithms",
			},
		]);
	});

	it("are those a hint is taken under, the default ring's past keys held to them too", async () => {
		const past = {
			kid: "past",
			alg: "EdDSA",
			"public-key": pem(ed25519),
			"expires-at": "2999-01-01T00:00:00Z",
		};
		const section = { ...rsa, previous: [past] };
		const iat = Math.floor(Date.now() / 1000);
		const claims = { iss: "https://as.example", sub: "a", aud: "c", iat, exp: iat + 60, sid: "s" };
		const signer = await open(
			{ "id-token-alg": "EdDSA" },
			{ signing: { kid: "past", alg: "EdDSA", "private-key": pem(ed25519) } },
		);
		const byPast = await signer.app.get(keys).sign(claims, "JWT");
		const alone = await open({}, section);
		expect([(await alone.check(byPast)).kind, await alone.read(byPast)]).toEqual([
			"valid",
			"subject",
		]);
		const under = await open(listed, section);
		expect([(await under.check(byPast)).kind, await under.read(byPast)]).toEqual([
			"invalid",
			"invalid",
		]);
	});

	it("are those a hint is taken under; without the list, the default ring's keys", async () => {
		const { app, check, read, tokenFor } = await open(listed);
		expect(await check(await tokenFor())).toMatchObject({ kind: "valid" });
		expect(await check(await tokenFor("ML-DSA-65"))).toMatchObject({ kind: "valid" });
		const iat = Math.floor(Date.now() / 1000);
		const claims = { iss: "https://as.example", sub: "a", aud: "c", iat, exp: iat + 60, sid: "s" };
		const signedBy = (algorithm: string) => app.get(keys).sign(claims, "JWT", { algorithm });
		expect(await check(await signedBy("ML-DSA-65"))).toMatchObject({ kind: "valid" });
		expect(await check(await signedBy("ES384"))).toEqual({ kind: "invalid" });
		expect(await read(await signedBy("ML-DSA-65"))).toBe("subject");
		expect(await read(await signedBy("ES384"))).toBe("invalid");
		const alone = await open({});
		expect(await alone.check(await signedBy("RS256"))).toMatchObject({ kind: "valid" });
		expect(await alone.check(await signedBy("ML-DSA-65"))).toEqual({ kind: "invalid" });
		const without = await open({
			"id-token-alg": "ML-DSA-65",
			"id-token-algorithms": ["ML-DSA-65"],
		});
		expect(await without.check(await signedBy("RS256"))).toEqual({ kind: "invalid" });
	});

	it("let ID tokens be signed beside a default ring of HS256, refused without the list", async () => {
		const pq = { "id-token-alg": "ML-DSA-65", "id-token-algorithms": ["ML-DSA-65"] };
		const { check, tokenFor } = await open(pq, hmac);
		const token = await tokenFor();
		expect(algOf(token)).toBe("ML-DSA-65");
		expect(await check(token)).toMatchObject({ kind: "valid" });
		expect(await refusalsOf({ "id-token-alg": "ML-DSA-65" }, hmac)).toEqual([
			{ where: "oidc", reason: "ID tokens need an asymmetric signing key" },
		]);
	});

	it("refuse boot where the list leaves id-token-alg out, or names one no current key signs with, HS256 or one twice", async () => {
		const at = "oidc.id-token-algorithms";
		const refused = async (names: readonly string[], section?: Record<string, unknown>) =>
			(await refusalsOf({ "id-token-algorithms": names }, section)).map((r) => r.where);
		expect(await refused(["ML-DSA-65"])).toEqual([at]);
		expect(await refused([])).toEqual([at]);
		expect(await refused(["RS256", "ML-DSA-87"])).toEqual([`${at}.1`]);
		expect(await refused(["RS256", "HS256"])).toEqual([`${at}.1`]);
		expect(
			await refusalsOf(
				{ "id-token-alg": "ML-DSA-65", "id-token-algorithms": ["ML-DSA-65", "HS256"] },
				hmac,
			),
		).toMatchObject([{ where: `${at}.1` }]);
		expect(await refused(["RS256", "RS256"])).toEqual([at]);
		const next = {
			kid: "n",
			alg: "ML-DSA-65",
			"public-key": pem(made.pq),
		};
		expect(await refused(["RS256", "ML-DSA-65"], { signing: rsa.signing, next })).toEqual([
			`${at}.1`,
		]);
		const [refusal] = await refusalsOf({ "id-token-algorithms": ["RS256", "ML-DSA-87"] });
		expect(refusal?.reason).not.toMatch(/RS256|ML-DSA/);
	});

	it("warn as before of an id-token-alg not RS256, however long the list, and of a next key that would leave the list unsigned", async () => {
		const pq = await open({ ...listed, "id-token-alg": "ML-DSA-65" });
		expect(pq.warned()).toEqual([
			{ level: "warn", event: "oidc.id_token_alg_not_rs256", fields: { alg: "ML-DSA-65" } },
		]);
		const next = {
			kid: "n",
			alg: "EdDSA",
			"public-key": pem(ed25519),
		};
		expect((await open(listed, { ...rsa, next })).warned()).toEqual([
			{
				level: "warn",
				event: "oidc.next_key_alg_differs",
				fields: {
					reason:
						"keys.next signs with EdDSA, not keys.signing's RS256, which oidc.id-token-algorithms names: when it becomes keys.signing, move the RS256 key to a ring of keys.rings with it, or take RS256 out of oidc.id-token-algorithms and oidc.id-token-alg",
				},
			},
		]);
		const onlyPq = { "id-token-alg": "ML-DSA-65", "id-token-algorithms": ["ML-DSA-65"] };
		expect((await open(onlyPq, { ...rsa, next })).warned().map((l) => l.event)).toEqual([
			"oidc.id_token_alg_not_rs256",
		]);
	});
});
