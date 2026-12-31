import { generateKeyPairSync, type KeyObject, sign } from "node:crypto";
import { describe, expect, it } from "vitest";
import { publicJwk, thumbprint, verifiedPayload } from "../src/contract.ts";
import { examples } from "./rfc9964.ts";

const text = (bytes: Uint8Array | undefined) => bytes && Buffer.from(bytes).toString();
const segment = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");

interface Signing {
	readonly alg: string;
	readonly publicKey: KeyObject;
	readonly privateKey: KeyObject;
	readonly hash: string | null;
}
const signing = (alg: string, hash: string | null, pair: object): Signing => ({
	alg,
	hash,
	...(pair as { publicKey: KeyObject; privateKey: KeyObject }),
});
const es256 = signing("ES256", "sha256", generateKeyPairSync("ec", { namedCurve: "P-256" }));
const mlDsa = [
	signing("ML-DSA-44", null, generateKeyPairSync("ml-dsa-44")),
	signing("ML-DSA-65", null, generateKeyPairSync("ml-dsa-65")),
	signing("ML-DSA-87", null, generateKeyPairSync("ml-dsa-87")),
];
const all = [
	es256,
	signing("ES384", "sha384", generateKeyPairSync("ec", { namedCurve: "P-384" })),
	signing("RS256", "sha256", generateKeyPairSync("rsa", { modulusLength: 2048 })),
	signing("EdDSA", null, generateKeyPairSync("ed25519")),
	...mlDsa,
];

/** A compact JWS over `{"a":1}` with the header given beside `alg`. */
function jws(by: Signing, header: Record<string, unknown> = {}): string {
	const input = `${segment({ alg: by.alg, ...header })}.${segment({ a: 1 })}`;
	const key = { key: by.privateKey, dsaEncoding: "ieee-p1363" } as const;
	return `${input}.${sign(by.hash, Buffer.from(input), key).toString("base64url")}`;
}

describe("the payload of a JWS whose signature holds", () => {
	it.each(examples)("takes RFC 9964's example of $jwk.alg", async ({ jwk, jws }) => {
		const read = publicJwk(jwk);
		expect(await thumbprint(jwk)).toBe(jwk.kid);
		expect(text(await verifiedPayload(jws, read?.key as KeyObject, jwk.alg))).toMatch(
			/^It’s a dangerous business, Frodo/,
		);
	});

	describe.each(all)("$alg", (by) => {
		const answer = (token: string, key = by.publicKey, alg = by.alg) =>
			verifiedPayload(token, key, alg).then(text);

		it("answers the payload under its key and algorithm", async () => {
			expect(await answer(jws(by))).toBe('{"a":1}');
		});

		it("takes a b64 that changes nothing", async () => {
			const taken = [
				{ b64: true },
				{ b64: false },
				{ b64: null },
				{ b64: true, crit: ["b64"] },
				{ b64: true, crit: ["b64", "b64"] },
			];
			for (const header of taken) {
				expect(await answer(jws(by, header)), JSON.stringify(header)).toBe('{"a":1}');
			}
		});

		it("refuses a header with a crit not understood, or another alg", async () => {
			const refused = [
				{ crit: [] },
				{ crit: [], b64: true },
				{ crit: null },
				{ crit: "b64", b64: true },
				{ crit: ["x"], x: 1 },
				{ crit: ["b64", "x"], b64: true, x: 1 },
				{ crit: ["b64"] },
				{ crit: ["b64"], b64: "true" },
				{ alg: undefined },
				{ alg: "none" },
				{ alg: by === es256 ? "ES384" : "ES256" },
			];
			for (const header of refused) {
				expect(await answer(jws(by, header)), JSON.stringify(header)).toBeUndefined();
			}
		});

		it("refuses another key, a private one, and another algorithm than the key's", async () => {
			const other = generateKeyPairSync("ec", { namedCurve: "P-521" }).publicKey;
			expect(await answer(jws(by), other)).toBeUndefined();
			expect(await answer(jws(by), by.privateKey)).toBeUndefined();
			for (const { alg } of all) {
				if (alg !== by.alg) expect(await answer(jws(by), by.publicKey, alg), alg).toBeUndefined();
			}
		});

		it("refuses a payload or signature changed, cut or missing", async () => {
			const [header, payload, signature] = jws(by).split(".") as [string, string, string];
			const refused = {
				"another payload": `${header}.${segment({ a: 2 })}.${signature}`,
				"a signature of zeros": `${header}.${payload}.${"A".repeat(signature.length)}`,
				"a signature cut": `${header}.${payload}.${signature.slice(0, -4)}`,
				"a signature longer": `${header}.${payload}.${signature}AAAA`,
				"no signature": `${header}.${payload}.`,
				"two segments": `${header}.${payload}`,
				"four segments": `${header}.${payload}.${signature}.${signature}`,
				"a header no JSON": `AAAA.${payload}.${signature}`,
				"a header no object": `${segment([1])}.${payload}.${signature}`,
				nothing: "",
			};
			for (const [name, token] of Object.entries(refused)) {
				expect(await answer(token), name).toBeUndefined();
			}
		});
	});

	it("never answers claims under a b64 of false that crit names", async () => {
		const header = { b64: false, crit: ["b64"] };
		// jose answers what the segment holds undecoded, which is no JSON object; ML-DSA none.
		expect(text(await verifiedPayload(jws(es256, header), es256.publicKey, "ES256"))).toBe(
			segment({ a: 1 }),
		);
		for (const by of mlDsa) {
			expect(await verifiedPayload(jws(by, header), by.publicKey, by.alg)).toBeUndefined();
		}
	});

	it("refuses a key of another kind signing under the alg it is asked for", async () => {
		for (const by of all) {
			for (const { alg } of all.filter((a) => a.alg !== by.alg)) {
				const claimed = jws(by, { alg });
				expect(
					await verifiedPayload(claimed, by.publicKey, alg),
					`${by.alg} as ${alg}`,
				).toBeUndefined();
			}
		}
	});

	it("takes an ML-DSA JWS in its one form alone", async () => {
		for (const by of mlDsa) {
			for (const token of [`${jws(by)}=`, `${jws(by)}\n`]) {
				expect(await verifiedPayload(token, by.publicKey, by.alg)).toBeUndefined();
			}
		}
	});

	it("knows no shared secret, no none, and no other name", async () => {
		for (const alg of ["HS256", "none", "ML-DSA-45", "constructor", ""]) {
			expect(await verifiedPayload(jws(es256), es256.publicKey, alg), alg).toBeUndefined();
		}
	});
});
