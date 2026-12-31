import {
	createPrivateKey,
	createPublicKey,
	generateKeyPairSync,
	type KeyObject,
	randomBytes,
} from "node:crypto";
import { readFileSync } from "node:fs";
import type { HttpRequest } from "@mod/http";
import http from "@mod/http/module";
import { httpConfig } from "@mod/http/testing";
import httpServer from "@mod/http-server/module";
import { assemble, BootRefused, kernelConfig } from "@mod/kernel";
import { quietRuntime, recordingLog } from "@mod/kernel/testing";
import { compactVerify, createLocalJWKSet, decodeProtectedHeader, type JSONWebKeySet } from "jose";
import { describe, expect, it } from "vitest";
import { keys } from "../src/contract.ts";
import { jwksResponse } from "../src/jwks/jwks.ts";
import keysModule from "../src/module.ts";
import { section } from "../src/section.ts";
import { type Rings, readRings } from "../src/signing/ring.ts";
import { accessSigner } from "../src/signing/signer.ts";
import { keysConfig } from "../src/testing.ts";

const recorded = recordingLog();
const runtime = quietRuntime({ log: recorded.log });

const pairs = {
	ES384: generateKeyPairSync("ec", { namedCurve: "P-384" }),
	"ML-DSA-44": generateKeyPairSync("ml-dsa-44"),
	"ML-DSA-65": generateKeyPairSync("ml-dsa-65"),
	"ML-DSA-87": generateKeyPairSync("ml-dsa-87"),
} as const;
type Alg = keyof typeof pairs;
const algs = Object.keys(pairs) as Alg[];
const pkcs8 = (key: KeyObject) => key.export({ format: "pem", type: "pkcs8" }).toString();
const spki = (key: KeyObject) => key.export({ format: "pem", type: "spki" }).toString();
const signing = (alg: string, key: KeyObject, kid = "k") => ({
	signing: { kid, alg, "private-key": pkcs8(key) },
});

const boot = (settings: unknown) =>
	assemble({
		modules: [http, httpServer, keysModule],
		config: { ...kernelConfig(), ...httpConfig(), keys: settings },
		runtime,
	});
const ringsOf = (settings: unknown): Rings => {
	const rings = readRings(section.parse(settings));
	if ("unreadable" in rings) throw new Error(rings.unreadable);
	return rings;
};
const published = (settings: unknown) =>
	JSON.parse(
		String(
			jwksResponse(ringsOf(settings), 0, { headers: new Headers() } as unknown as HttpRequest, 60)
				.body,
		),
	) as JSONWebKeySet;

describe("signing with ES384 and ML-DSA", () => {
	it("signs under the algorithm written, and verifies it itself and as another library does by the published set", async () => {
		for (const alg of algs) {
			const settings = signing(alg, pairs[alg].privateKey);
			const app = await boot(settings);
			const k = app.get(keys);
			expect([k.algorithm(), k.asymmetric()], alg).toEqual([alg, true]);
			const token = await k.sign({ sub: "ä" }, "JWT");
			expect(decodeProtectedHeader(token), alg).toEqual({ alg, typ: "JWT", kid: "k" });
			expect(await k.verify(token, "JWT"), alg).toEqual({ kind: "valid", claims: { sub: "ä" } });
			const read = await compactVerify(token, createLocalJWKSet(published(settings)));
			expect(JSON.parse(new TextDecoder().decode(read.payload)), alg).toEqual({ sub: "ä" });
			const [head, body, signature = ""] = token.split(".");
			const at = Math.floor(signature.length / 2);
			const other = signature[at] === "A" ? "B" : "A";
			const forged = `${head}.${body}.${signature.slice(0, at)}${other}${signature.slice(at + 1)}`;
			expect(await k.verify(forged, "JWT"), alg).toEqual({ kind: "invalid", reason: "signature" });
		}
	});

	it("signs access tokens under them too", async () => {
		for (const alg of algs) {
			const access = accessSigner(
				ringsOf(signing(alg, pairs[alg].privateKey)),
				() => 0,
				recorded.log,
			);
			const token = await access.sign({ sub: "a" });
			expect(decodeProtectedHeader(token), alg).toEqual({ alg, typ: "at+jwt", kid: "k" });
			expect((await access.verify(token)).kind, alg).toBe("valid");
		}
	});

	it("publishes an ML-DSA key as an AKP key, by its public member alone", () => {
		for (const alg of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const) {
			const [key] = published(signing(alg, pairs[alg].privateKey)).keys;
			const { pub } = pairs[alg].publicKey.export({ format: "jwk" }) as { pub?: string };
			expect(key).toEqual({ kty: "AKP", alg, pub, kid: "k", use: "sig" });
		}
	});

	it("verifies by a next and a previous key of them", async () => {
		const settings = {
			...keysConfig().keys,
			next: { kid: "next", alg: "ML-DSA-65", "public-key": spki(pairs["ML-DSA-65"].publicKey) },
			previous: [
				{
					kid: "old",
					alg: "ES384",
					"public-key": spki(pairs.ES384.publicKey),
					"expires-at": "2999-01-01T00:00:00Z",
				},
			],
		};
		const k = (await boot(settings)).get(keys);
		expect(k.nextAlgorithm()).toBe("ML-DSA-65");
		for (const [kid, alg] of [
			["next", "ML-DSA-65"],
			["old", "ES384"],
		] as const) {
			const signer = (await boot(signing(alg, pairs[alg].privateKey, kid))).get(keys);
			const token = await signer.sign({ sub: "a" }, "JWT");
			expect((await k.verify(token, "JWT")).kind, kid).toBe("valid");
		}
	});

	it("refuses a key of another curve or set than its alg names", async () => {
		const p256 = generateKeyPairSync("ec", { namedCurve: "P-256" });
		const wrong: [alg: string, key: KeyObject][] = [
			["ES384", p256.privateKey],
			["ES256", pairs.ES384.privateKey],
			["ML-DSA-65", pairs["ML-DSA-44"].privateKey],
			["ML-DSA-44", pairs["ML-DSA-87"].privateKey],
			["ML-DSA-44", pairs.ES384.privateKey],
			["EdDSA", pairs["ML-DSA-65"].privateKey],
		];
		for (const [alg, key] of wrong) {
			const refused = await boot(signing(alg, key)).catch((error) => error);
			expect(refused, alg).toBeInstanceOf(BootRefused);
			expect((refused as BootRefused).refusals.map((r) => r.where)).toEqual([
				"keys.signing.private-key",
			]);
		}
	});

	it("reads an ML-DSA key as OpenSSL writes it, its seed and its expanded key both", async () => {
		const pem = readFileSync(new URL("fixtures/ml-dsa-44-openssl.pem", import.meta.url), "utf8");
		const app = await boot({ signing: { kid: "o", alg: "ML-DSA-44", "private-key": pem } });
		const token = await app.get(keys).sign({ sub: "a" }, "JWT");
		const key = createPublicKey(createPrivateKey(pem));
		expect((await compactVerify(token, key)).protectedHeader.kid).toBe("o");
	});
});

describe("a signing key of an algorithm being withdrawn", () => {
	const warned = () =>
		recorded.lines().filter((line) => line.event === "keys.signing_algorithm_deprecated");
	const started = async (settings: unknown) => {
		const before = warned().length;
		const app = await boot(settings);
		await app.start();
		await app.stop(1000);
		return warned()
			.slice(before)
			.map(({ level, fields }) => ({ level, fields }));
	};

	it("is warned of at every start, by its algorithm alone", async () => {
		const old = {
			EdDSA: generateKeyPairSync("ed25519"),
			ES256: generateKeyPairSync("ec", { namedCurve: "P-256" }),
		};
		for (const [alg, { privateKey }] of Object.entries(old)) {
			const told = [{ level: "warn", fields: { alg } }];
			expect(await started(signing(alg, privateKey)), alg).toEqual(told);
			expect(await started(signing(alg, privateKey)), alg).toEqual(told);
		}
	});

	it("is not RS256's, HS256's, ES384's or ML-DSA's, nor a next or previous key's", async () => {
		const quiet: unknown[] = [
			keysConfig().keys,
			{ signing: { kid: "h", alg: "HS256", secret: randomBytes(32).toString("hex") } },
			...algs.map((alg) => signing(alg, pairs[alg].privateKey)),
		];
		const ed = spki(generateKeyPairSync("ed25519").publicKey);
		quiet.push({
			...keysConfig().keys,
			next: { kid: "n", alg: "EdDSA", "public-key": ed },
			previous: [
				{ kid: "p", alg: "EdDSA", "public-key": ed, "expires-at": "2999-01-01T00:00:00Z" },
			],
		});
		for (const settings of quiet) expect(await started(settings)).toEqual([]);
	});
});
