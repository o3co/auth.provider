import { generateKeyPairSync, type KeyObject, randomBytes } from "node:crypto";
import { listening } from "@mod/http";
import http from "@mod/http/module";
import { httpConfig } from "@mod/http/testing";
import httpServer from "@mod/http-server/module";
import { assemble, BootRefused, kernelConfig } from "@mod/kernel";
import { quietRuntime, recordingLog } from "@mod/kernel/testing";
import { decodeProtectedHeader } from "jose";
import { afterEach, describe, expect, it } from "vitest";
import { accessTokenSigning, type Keys, keys } from "../src/contract.ts";
import keysModule from "../src/module.ts";

const january = Date.parse("2026-01-01T00:00:00Z");
let now = january;
let stop: () => Promise<void> = async () => {};
afterEach(async () => {
	now = january;
	await stop();
	stop = async () => {};
});
const recorded = recordingLog();
const runtime = quietRuntime({ clock: { now: () => now }, log: recorded.log });

async function open(section: unknown) {
	const app = await assemble({
		modules: [http, httpServer, keysModule],
		config: { ...kernelConfig(), ...httpConfig(), keys: section },
		runtime,
	});
	return { app, k: app.get(keys), access: app.get(accessTokenSigning) };
}
const refusalsOf = async (section: unknown) => {
	const refused = await open(section).catch((error: unknown) => error);
	expect(refused).toBeInstanceOf(BootRefused);
	return (refused as BootRefused).refusals;
};

const made = {
	rsa: generateKeyPairSync("rsa", { modulusLength: 2048 }),
	pq: generateKeyPairSync("ml-dsa-65"),
	pqOld: generateKeyPairSync("ml-dsa-65"),
	pqNext: generateKeyPairSync("ml-dsa-65"),
	p256: generateKeyPairSync("ec", { namedCurve: "P-256" }),
	p256Old: generateKeyPairSync("ec", { namedCurve: "P-256" }),
	p384: generateKeyPairSync("ec", { namedCurve: "P-384" }),
};
const priv = (key: KeyObject) => key.export({ format: "pem", type: "pkcs8" }).toString();
const pub = (key: KeyObject) => key.export({ format: "pem", type: "spki" }).toString();
const until = "2026-06-01T00:00:00Z";

/** RS256 by default; its past key, of another algorithm, still verifies. */
const main = {
	signing: { kid: "main", alg: "RS256", "private-key": priv(made.rsa.privateKey) },
	previous: [
		{ kid: "es-old", alg: "ES256", "public-key": pub(made.p256Old.publicKey), "expires-at": until },
	],
};
const pq = {
	alg: "ML-DSA-65",
	signing: { kid: "pq", "private-key": priv(made.pq.privateKey) },
	next: { kid: "pq-next", "public-key": pub(made.pqNext.publicKey) },
	previous: [{ kid: "pq-old", "public-key": pub(made.pqOld.publicKey), "expires-at": until }],
};
const es = { alg: "ES256", signing: { kid: "es", "private-key": priv(made.p256.privateKey) } };
const both = { ...main, rings: { pq, es } };

/** The same key as the one signing in a ring of its own, so tests sign with keys that only verify here. */
const signerWith = async (alg: string, key: KeyObject, kid: string) =>
	open({ signing: { kid, alg, "private-key": priv(key) } });

const unknown = { kind: "invalid", reason: "kid_unknown" };

describe("further rings", () => {
	it("sign where their algorithm is named; the default ring signs where none is", async () => {
		const { k, access } = await open(both);
		const signed = [
			[await k.sign({ sub: "a" }, "JWT"), "RS256", "main"],
			[await k.sign({ sub: "a" }, "JWT", {}), "RS256", "main"],
			[await k.sign({ sub: "a" }, "JWT", { algorithm: "RS256" }), "RS256", "main"],
			[await k.sign({ sub: "a" }, "JWT", { algorithm: "ML-DSA-65" }), "ML-DSA-65", "pq"],
			[await access.sign({ sub: "a" }), "RS256", "main"],
			[await access.sign({ sub: "a" }, { algorithm: "ES256" }), "ES256", "es"],
		] as const;
		for (const [token, alg, kid] of signed) {
			expect(decodeProtectedHeader(token)).toMatchObject({ alg, kid });
		}
	});

	it("name each algorithm a current key signs with, and the default ring's as before", async () => {
		const { k, access } = await open(both);
		const signing = ["ES256", "ML-DSA-65", "RS256"];
		expect([...k.algorithms()].sort()).toEqual(signing);
		expect([...access.algorithms()].sort()).toEqual(signing);
		expect([k.algorithm(), k.nextAlgorithm(), k.asymmetric()]).toEqual(["RS256", undefined, true]);
		expect((await open(main)).k.algorithms()).toEqual(["RS256"]);
	});

	it("leave the default ring's next key verifying where no algorithm is named", async () => {
		const next = { kid: "main-next", alg: "ES384", "public-key": pub(made.p384.publicKey) };
		const { k } = await open({ ...both, next });
		expect(k.nextAlgorithm()).toBe("ES384");
		const token = await (await signerWith("ES384", made.p384.privateKey, "main-next")).k.sign(
			{},
			"JWT",
		);
		expect((await k.verify(token, "JWT")).kind).toBe("valid");
		expect(await k.verify(token, "JWT", { algorithms: ["ML-DSA-65"] })).toEqual(unknown);
	});

	it("tell the algorithms of every key written, the next and the previous among them, ended or not", async () => {
		const written = async (section: unknown) =>
			[...(await open(section)).access.writtenAlgorithms()].sort();
		expect(await written(main)).toEqual(["ES256", "RS256"]);
		now = Date.parse(until);
		expect(await written(main)).toEqual(["ES256", "RS256"]);
		expect(await written({ ...main, rings: { pq } })).toEqual(["ES256", "ML-DSA-65", "RS256"]);
	});

	it("refuse to sign under an algorithm no current key has, as the caller's mistake", async () => {
		const { k, access } = await open({ ...main, rings: { pq } });
		for (const algorithm of ["ES256", "HS256", "none", ""]) {
			await expect(k.sign({ sub: "a" }, "JWT", { algorithm }), algorithm).rejects.toThrow(
				TypeError,
			);
			await expect(access.sign({ sub: "a" }, { algorithm }), algorithm).rejects.toThrow(TypeError);
		}
	});

	it("verify where their algorithm is named alone, each of their keys as the default ring's do", async () => {
		const { k, access } = await open(both);
		const algorithms = ["ML-DSA-65"];
		const byPq = await k.sign({ sub: "a" }, "JWT", { algorithm: "ML-DSA-65" });
		expect(await k.verify(byPq, "JWT")).toEqual(unknown);
		expect(await k.verify(byPq, "JWT", {})).toEqual(unknown);
		expect(await k.verify(byPq, "JWT", { algorithms: ["RS256", "ES256"] })).toEqual(unknown);
		expect(await k.verify(byPq, "JWT", { algorithms: [] })).toEqual(unknown);
		expect((await k.verify(byPq, "JWT", { algorithms })).kind).toBe("valid");
		const accessByPq = await access.sign({ sub: "a" }, { algorithm: "ML-DSA-65" });
		expect(await access.verify(accessByPq)).toEqual(unknown);
		expect((await access.verify(accessByPq, { algorithms })).kind).toBe("valid");
		for (const algorithm of ["RS256", "ES256"]) {
			const token = await access.sign({ sub: "a" }, { algorithm });
			expect(await access.verify(token, { algorithms }), algorithm).toEqual(unknown);
			expect((await access.verify(token, { algorithms: [algorithm] })).kind).toBe("valid");
		}
		for (const [kid, pair] of [
			["pq-old", made.pqOld],
			["pq-next", made.pqNext],
		] as const) {
			const token = await (await signerWith("ML-DSA-65", pair.privateKey, kid)).k.sign({}, "JWT");
			now = Date.parse(until) - 1;
			expect((await k.verify(token, "JWT", { algorithms })).kind, kid).toBe("valid");
			expect(await k.verify(token, "JWT"), kid).toEqual(unknown);
			expect(await k.verify(token, "JWT", { algorithms: ["RS256"] }), kid).toEqual(unknown);
			now += 1;
			expect(await k.verify(token, "JWT", { algorithms }), kid).toEqual(
				kid === "pq-old"
					? { kind: "invalid", reason: "kid_expired" }
					: { kind: "valid", claims: {} },
			);
			now = january;
		}
	});

	it("limit by the key's algorithm, whichever ring holds it: a named one refuses the default ring's key of another", async () => {
		const { k } = await open({ ...main, rings: { pq } });
		const old = (await signerWith("ES256", made.p256Old.privateKey, "es-old")).k;
		const byOld = await old.sign({ sub: "a" }, "JWT");
		expect((await k.verify(byOld, "JWT")).kind).toBe("valid");
		expect(await k.verify(byOld, "JWT", { algorithms: ["ML-DSA-65"] })).toEqual(unknown);
		expect(await k.verify(byOld, "JWT", { algorithms: ["RS256", "ML-DSA-65"] })).toEqual(unknown);
		expect((await k.verify(byOld, "JWT", { algorithms: ["ES256"] })).kind).toBe("valid");
		now = Date.parse(until);
		expect(await k.verify(byOld, "JWT", { algorithms: ["ES256"] })).toEqual({
			kind: "invalid",
			reason: "kid_expired",
		});
		now = january;
		const byMain = await k.sign({ sub: "a" }, "JWT");
		expect(await k.verify(byMain, "JWT", { algorithms: ["ML-DSA-65"] })).toEqual(unknown);
	});

	it("stay out where no algorithm is named, though the default ring has a key of theirs", async () => {
		const { k, access } = await open(both);
		const byEs = await k.sign({ sub: "a" }, "JWT", { algorithm: "ES256" });
		expect(await k.verify(byEs, "JWT")).toEqual(unknown);
		expect((await k.verify(byEs, "JWT", { algorithms: ["ES256"] })).kind).toBe("valid");
		const accessByEs = await access.sign({ sub: "a" }, { algorithm: "ES256" });
		expect(await access.verify(accessByEs)).toEqual(unknown);
	});

	it("never let another ring's key stand for the kid a token names", async () => {
		const { k } = await open(both);
		const forged = await (await signerWith("ES256", made.p256.privateKey, "pq")).k.sign({}, "JWT");
		for (const [algorithms, reason] of [
			[["ML-DSA-65"], "signature"],
			[["ES256", "ML-DSA-65"], "signature"],
			[["ES256"], "kid_unknown"],
			[undefined, "kid_unknown"],
		] as const) {
			expect(await k.verify(forged, "JWT", { algorithms })).toEqual({ kind: "invalid", reason });
		}
	});

	it("keep keys' sign and verify off access tokens, an algorithm named or not", async () => {
		const { k, access } = await open(both);
		const token = await access.sign({ sub: "a" }, { algorithm: "ES256" });
		for (const typ of ["at+jwt", "AT+JWT", "application/at+jwt", "Application/AT+JWT"]) {
			await expect(k.sign({}, typ, { algorithm: "ES256" }), typ).rejects.toThrow(TypeError);
			await expect(k.verify(token, typ, { algorithms: ["ES256"] }), typ).rejects.toThrow(TypeError);
		}
	});

	it("are published in the one key set, their ended keys left out, beside a default ring of HMAC too", async () => {
		const setOf = async (section: unknown) => {
			const { app } = await open(section);
			await app.start();
			stop = () => app.stop(1000);
			const at = `http://127.0.0.1:${app.get(listening).port()}/.well-known/jwks.json`;
			const response = await fetch(at);
			const { keys: found = [] } = (await response.json()) as { keys?: Record<string, unknown>[] };
			await stop();
			stop = async () => {};
			const secret = ["d", "p", "q", "dp", "dq", "qi", "oth", "priv", "k"];
			expect(found.flatMap(Object.keys).filter((member) => secret.includes(member))).toEqual([]);
			return found.map((key) => `${key.kid} ${key.alg}`);
		};
		const pqKeys = ["pq ML-DSA-65", "pq-old ML-DSA-65", "pq-next ML-DSA-65"];
		expect(await setOf(both)).toEqual(["main RS256", "es-old ES256", ...pqKeys, "es ES256"]);
		const hmac = { kid: "h", alg: "HS256", secret: randomBytes(32).toString("hex") };
		expect(await setOf({ signing: hmac, rings: { pq } })).toEqual(pqKeys);
		now = Date.parse(until);
		expect(await setOf(both)).toEqual([
			"main RS256",
			"pq ML-DSA-65",
			"pq-next ML-DSA-65",
			"es ES256",
		]);
	});

	it("refuse boot on a kid or a signing algorithm another ring has, HS256, a name that is no name, and an unreadable key", async () => {
		const withRing = (ring: unknown, name = "pq") => ({ ...main, rings: { [name]: ring } });
		const other = { kid: "x", "private-key": priv(made.pqOld.privateKey) };
		const cases: Record<string, [section: unknown, where: string]> = {
			"the default ring's kid": [
				withRing({ ...pq, signing: { ...pq.signing, kid: "main" } }),
				"keys.rings.pq",
			],
			"the default ring's previous kid": [
				withRing({ ...pq, next: { ...pq.next, kid: "es-old" } }),
				"keys.rings.pq",
			],
			"the default ring's next kid": [
				{
					...withRing({ ...pq, signing: { ...pq.signing, kid: "main-next" } }),
					next: { kid: "main-next", alg: "ES256", "public-key": pub(made.p256.publicKey) },
				},
				"keys.rings.pq",
			],
			"a kid twice in the ring": [
				withRing({ ...pq, next: { ...pq.next, kid: "pq" } }),
				"keys.rings.pq",
			],
			"a further ring's kid": [
				{ ...main, rings: { pq, es: { ...es, signing: { ...es.signing, kid: "pq-old" } } } },
				"keys.rings.es",
			],
			"the default ring's algorithm": [
				withRing({ alg: "RS256", signing: { kid: "r", "private-key": priv(made.rsa.privateKey) } }),
				"keys.rings.pq.alg",
			],
			"a further ring's algorithm": [
				{ ...main, rings: { pq, more: { alg: "ML-DSA-65", signing: other } } },
				"keys.rings.more.alg",
			],
			HS256: [withRing({ alg: "HS256", signing: other }), "keys.rings.pq.alg"],
			"an algorithm on a key": [
				withRing({ ...pq, signing: { ...pq.signing, alg: "ML-DSA-65" } }),
				"keys.rings.pq.signing",
			],
			"a signing key of another set": [
				withRing({ ...pq, alg: "ML-DSA-44" }),
				"keys.rings.pq.signing.private-key",
			],
			"a next key of another set": [
				withRing({ ...pq, next: { kid: "n", "public-key": pub(made.p256.publicKey) } }),
				"keys.rings.pq.next.public-key",
			],
			"a previous key of another algorithm": [
				withRing({
					...pq,
					previous: [{ kid: "n", "public-key": pub(made.p256Old.publicKey), "expires-at": until }],
				}),
				"keys.rings.pq.previous.0.public-key",
			],
			"a previous key that is none": [
				withRing({ ...pq, previous: [{ kid: "n", "public-key": "x", "expires-at": until }] }),
				"keys.rings.pq.previous.0.public-key",
			],
		};
		for (const [name, [section, where]] of Object.entries(cases)) {
			expect(
				(await refusalsOf(section)).map((r) => r.where),
				name,
			).toEqual([where]);
		}
		expect((await refusalsOf(withRing(pq, "No Name")))[0]?.where).toMatch(/^keys\.rings/);
		const [unreadable] = await refusalsOf(withRing({ ...pq, alg: "ML-DSA-44" }));
		expect(unreadable?.reason).toContain("keys.rings.pq.alg names");
	});

	it("do not warn of an algorithm being withdrawn: such a ring is kept on purpose", async () => {
		const before = recorded.lines().length;
		const { app } = await open(both);
		await app.start();
		await app.stop(1000);
		const events = recorded
			.lines()
			.slice(before)
			.map((line) => line.event);
		expect(events).not.toContain("keys.signing_algorithm_deprecated");
	});

	it("leave a section that names none as it was", async () => {
		const { k } = await open(main);
		const read: Keys = k;
		expect((await read.verify(await read.sign({ sub: "a" }, "JWT"), "JWT")).kind).toBe("valid");
	});
});
