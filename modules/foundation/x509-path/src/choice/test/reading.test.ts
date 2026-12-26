import { generateKeyPairSync, type KeyObject, X509Certificate } from "node:crypto";
import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import { describe, expect, it, vi } from "vitest";
import {
	ecKeys,
	type Issued,
	issue,
	type Keys,
	pssKeys,
	rsaKeys,
	spkiAsPss,
} from "../../testing.ts";
import { chosen, trustOf } from "../choice.ts";
import { ordinaryRoot, outOfShape } from "./fixtures/keys.ts";

// Notes each DER node's X509Certificate reads, the choice's and the test's alike.
const noted = vi.hoisted(() => ({ read: new Set<string>() }));
vi.mock("node:crypto", async (original) => {
	const real = await original<typeof import("node:crypto")>();
	class Noted extends real.X509Certificate {
		constructor(der: ConstructorParameters<typeof real.X509Certificate>[0]) {
			noted.read.add(Buffer.from(der as Uint8Array).toString("hex"));
			super(der);
		}
	}
	return { ...real, X509Certificate: Noted };
});

/** A trust of these anchors alone. */
const anchoring = (...anchors: Uint8Array[]) => trustOf({ anchors, selfSignedAnchorsOnly: false });
const hex = (der: Uint8Array) => Buffer.from(der).toString("hex");
/** Whether node read any of `ders` while `run` ran. */
const readAny = (ders: readonly Uint8Array[], run: () => void) => {
	noted.read.clear();
	run();
	return ders.some((der) => noted.read.has(hex(der)));
};
const subjectsOf = (picked: ReturnType<typeof chosen>) =>
	picked.kind === "chain"
		? picked.chain.map((der) => new X509Certificate(der).subject.replace(/^CN=/, ""))
		: picked.kind;

const ecPublicKey = "1.2.840.10045.2.1";
/** An algorithm identifier no list holds. */
const unknown = "1.3.6.1.4.1.99999.2";
/** P-256's domain parameters written out (RFC 3279 §2.3.5's ECParameters), as `openssl ecparam -param_enc explicit` writes them. */
const p256WrittenOut = new Uint8Array(
	Buffer.from(
		"3081f7020101302c06072a8648ce3d0101022100ffffffff00000001000000000000000000000000ffffffffffffffffffffffff305b0420ffffffff00000001000000000000000000000000fffffffffffffffffffffffc04205ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b031500c49d360886e704936a6678e1139d26b7819f7e900441046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5022100ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551020101",
		"hex",
	),
);
/** `keys`' P-256 point under `algorithm` with `params`, none where left out. */
async function keyAs(keys: Keys, algorithm: string, params?: asn1js.AsnType): Promise<Uint8Array> {
	const named = pkijs.PublicKeyInfo.fromBER(
		await globalThis.crypto.subtle.exportKey("spki", keys.publicKey),
	);
	const spki = new pkijs.PublicKeyInfo({
		algorithm: new pkijs.AlgorithmIdentifier({
			algorithmId: algorithm,
			...(params ? { algorithmParams: params } : {}),
		}),
		subjectPublicKey: named.subjectPublicKey,
	});
	return new Uint8Array(spki.toSchema().toBER(false));
}
/** `keys`' P-256 point under `algorithm`, its curve's parameters written out rather than named. */
const writtenOut = (keys: Keys, algorithm = ecPublicKey) =>
	keyAs(keys, algorithm, asn1js.fromBER(p256WrittenOut).result);
/** Keys outside both lists, each as `keys`' P-256 point written another way. */
const unlistedKeys: readonly [string, (keys: Keys) => Promise<Uint8Array>][] = [
	["EC with its curve's parameters written out", (keys) => writtenOut(keys)],
	[
		"the same parameters under an algorithm identifier no list holds",
		(keys) => writtenOut(keys, unknown),
	],
	["EC with NULL parameters", (keys) => keyAs(keys, ecPublicKey, new asn1js.Null())],
	["EC with no parameters", (keys) => keyAs(keys, ecPublicKey)],
	[
		"an algorithm identifier no list holds, over P-256 named",
		(keys) => keyAs(keys, unknown, new asn1js.ObjectIdentifier({ value: "1.2.840.10045.3.1.7" })),
	],
];
/** A public key node makes, as SubjectPublicKeyInfo DER. */
const spkiOf = (type: string, options: object = {}) => {
	const make = generateKeyPairSync as (t: string, o: object) => { publicKey: KeyObject };
	return new Uint8Array(make(type, options).publicKey.export({ type: "spki", format: "der" }));
};

/** The twelve SLH-DSA parameter sets, as node names them. */
const slhDsa = ["sha2", "shake"].flatMap((hash) =>
	["128s", "128f", "192s", "192f", "256s", "256f"].map((set) => `slh-dsa-${hash}-${set}`),
);
/** A root, an intermediate "I" under it, and a leaf under "I". */
async function ordinary() {
	const root = await issue({ cn: "R", ca: true });
	const first = await issue({ cn: "I", by: root, ca: true });
	const leaf = await issue({ cn: "leaf", by: first });
	return { root, first, leaf };
}

describe("what node reads", () => {
	it.each(unlistedKeys)(
		"reads no sent certificate whose key is %s, takes it as no issuer, and still takes a chain sent beside it",
		async (_, written) => {
			const { root, first, leaf } = await ordinary();
			// The intermediate's own key and name, its key written another way.
			const unlisted = await issue({
				cn: "I",
				keys: first.keys,
				by: root,
				ca: true,
				spki: await written(first.keys),
			});
			let alone: ReturnType<typeof chosen> | undefined;
			let beside: ReturnType<typeof chosen> | undefined;
			const read = readAny([unlisted.der], () => {
				alone = chosen(leaf.der, [unlisted.der], anchoring(root.der), 4);
				beside = chosen(leaf.der, [unlisted.der, first.der], anchoring(root.der), 4);
			});
			expect(read).toBe(false);
			expect(alone).toEqual({ kind: "path" });
			expect(beside).toEqual({ kind: "chain", chain: [leaf.der, first.der, root.der] });
		},
	);

	it.each([
		["RSA", async () => ({ keys: await rsaKeys(2048) })],
		[
			"RSA-PSS under its own identifier",
			async () => {
				const keys = await pssKeys("SHA-256");
				return { keys, spki: await spkiAsPss(keys) };
			},
		],
		["EC on P-256", async () => ({})],
		["EC on P-384", async () => ({ keys: await ecKeys("P-384") })],
		["EC on P-521", async () => ({ keys: await ecKeys("P-521") })],
	] as const)(
		"reads a sent certificate whose key is %s, and takes it as an issuer",
		async (_, keyed) => {
			const root = await issue({ cn: "R", ca: true });
			const first = await issue({ cn: "I", by: root, ca: true, ...(await keyed()) });
			const leaf = await issue({ cn: "leaf", by: first });
			let picked: ReturnType<typeof chosen> | undefined;
			const read = readAny([first.der], () => {
				picked = chosen(leaf.der, [first.der], anchoring(root.der), 4);
			});
			expect(read).toBe(true);
			expect(picked).toEqual({ kind: "chain", chain: [leaf.der, first.der, root.der] });
		},
	);

	it.each(Object.entries(outOfShape).filter(([label]) => label !== "rsaLongExponent3072"))(
		"reads no sent certificate whose key is not RSA, RSA-PSS, or EC on P-256, P-384 or P-521: %s",
		async (_, { issuer }) => {
			const { root, first, leaf } = await ordinary();
			let picked: ReturnType<typeof chosen> | undefined;
			const read = readAny([issuer], () => {
				picked = chosen(leaf.der, [issuer, first.der], anchoring(root.der), 4);
			});
			expect(read).toBe(false);
			expect(picked && subjectsOf(picked)).toEqual(["leaf", "I", "R"]);
		},
	);

	it.each(unlistedKeys)(
		"reads no leaf whose key is %s, nor anything after it: malformed",
		async (_, written) => {
			const { root, first } = await ordinary();
			const own = await issue({ cn: "leaf", by: first });
			const leaf = await issue({
				cn: "leaf",
				keys: own.keys,
				by: first,
				spki: await written(own.keys),
			});
			let picked: ReturnType<typeof chosen> | undefined;
			const read = readAny([leaf.der, first.der], () => {
				picked = chosen(leaf.der, [first.der], anchoring(root.der), 4);
			});
			expect(read).toBe(false);
			expect(picked).toEqual({ kind: "malformed" });
		},
	);

	it.each([
		["HashML-DSA-44", "2.16.840.1.101.3.4.3.32"],
		["HashML-DSA-65", "2.16.840.1.101.3.4.3.33"],
		["HashML-DSA-87", "2.16.840.1.101.3.4.3.34"],
	])("reads no leaf whose key is %s, and takes it as malformed", async (_, algorithm) => {
		const { root, first } = await ordinary();
		const named = pkijs.PublicKeyInfo.fromBER(spkiOf("ml-dsa-44"));
		named.algorithm = new pkijs.AlgorithmIdentifier({ algorithmId: algorithm });
		const spki = new Uint8Array(named.toSchema().toBER(false));
		const leaf = await issue({ cn: "leaf", by: first, spki });
		let picked: ReturnType<typeof chosen> | undefined;
		const read = readAny([leaf.der], () => {
			picked = chosen(leaf.der, [first.der], anchoring(root.der), 4);
		});
		expect(read).toBe(false);
		expect(picked).toEqual({ kind: "malformed" });
	});

	it("takes a sent certificate of a listed kind that node cannot read as malformed", async () => {
		const { root, first, leaf } = await ordinary();
		// The intermediate again, its serial number padded with a zero octet (X.690 §8.3.2): pkijs reads it, node does not.
		const padded = pkijs.Certificate.fromBER(first.der);
		const serial = padded.serialNumber.valueBlock.valueHexView;
		padded.serialNumber = new asn1js.Integer({ valueHex: new Uint8Array([0, ...serial]).buffer });
		const der = new Uint8Array(padded.toSchema(true).toBER(false));
		expect(() => pkijs.Certificate.fromBER(der)).not.toThrow();
		let picked: ReturnType<typeof chosen> | undefined;
		const read = readAny([der], () => {
			picked = chosen(leaf.der, [der, first.der], anchoring(root.der), 4);
		});
		expect(read).toBe(true);
		expect(picked).toEqual({ kind: "malformed" });
	});

	it("reads no leaf of another kind of key, and takes it as malformed: DSA", () => {
		const { issuer: dsa } = outOfShape.dsa as { issuer: Uint8Array };
		let picked: ReturnType<typeof chosen> | undefined;
		const read = readAny([dsa], () => {
			picked = chosen(dsa, [], anchoring(ordinaryRoot), 4);
		});
		expect(read).toBe(false);
		expect(picked).toEqual({ kind: "malformed" });
	});

	it.each([
		["RSA", async () => ({ keys: await rsaKeys(2048) })],
		["RSA-PSS, as webcrypto writes it", async () => ({ keys: await pssKeys("SHA-256") })],
		[
			"RSA-PSS under its own identifier",
			async () => ({ spki: spkiOf("rsa-pss", { modulusLength: 2048 }) }),
		],
		["EC on P-384", async () => ({ spki: spkiOf("ec", { namedCurve: "secp384r1" }) })],
		[
			"EC on another named curve, brainpoolP256r1",
			async () => ({ spki: spkiOf("ec", { namedCurve: "brainpoolP256r1" }) }),
		],
		["Ed25519", async () => ({ spki: spkiOf("ed25519") })],
		["Ed448", async () => ({ spki: spkiOf("ed448") })],
		["ML-DSA-44", async () => ({ spki: spkiOf("ml-dsa-44") })],
		["ML-DSA-65", async () => ({ spki: spkiOf("ml-dsa-65") })],
		["ML-DSA-87", async () => ({ spki: spkiOf("ml-dsa-87") })],
		...slhDsa.map((type) => [type.toUpperCase(), async () => ({ spki: spkiOf(type) })] as const),
	] as const)("takes a leaf whose key is %s", async (_, keyed) => {
		const { root, first } = await ordinary();
		const leaf: Issued = await issue({ cn: "leaf", by: first, ...(await keyed()) });
		expect(subjectsOf(chosen(leaf.der, [first.der], anchoring(root.der), 4))).toEqual([
			"leaf",
			"I",
			"R",
		]);
	});

	it("holds an anchor to no key: one whose curve's parameters are written out still issues", async () => {
		const own = await issue({ cn: "R", ca: true });
		const root = await issue({
			cn: "R",
			keys: own.keys,
			ca: true,
			spki: await writtenOut(own.keys),
		});
		const leaf = await issue({ cn: "leaf", by: root });
		expect(chosen(leaf.der, [], anchoring(root.der), 4)).toEqual({
			kind: "chain",
			chain: [leaf.der, root.der],
		});
	});

	it("holds an intermediate the trust holds to no key, and reads no sent copy of it again", async () => {
		const root = await issue({ cn: "R", ca: true });
		const own = await issue({ cn: "I", by: root, ca: true });
		const spki = await writtenOut(own.keys);
		const held = await issue({ cn: "I", keys: own.keys, by: root, ca: true, spki });
		const leaf = await issue({ cn: "leaf", by: held });
		const trust = trustOf({
			anchors: [root.der],
			intermediates: [held.der],
			selfSignedAnchorsOnly: true,
		});
		const chain = { kind: "chain", chain: [leaf.der, held.der, root.der] };
		const read = readAny([held.der], () => {
			expect(chosen(leaf.der, [], trust, 4)).toEqual(chain);
			expect(chosen(leaf.der, [new Uint8Array(held.der)], trust, 4)).toEqual(chain);
		});
		expect(read).toBe(false);
	});

	it("takes a sent copy of an anchor as the anchor, whatever its key: first among issuers, in the order sent", async () => {
		const own = await issue({ cn: "R", ca: true });
		const spki = await writtenOut(own.keys);
		// Two anchors alike but for their serials: each issues the leaf.
		const anchors = [
			await issue({ cn: "R", keys: own.keys, ca: true, spki }),
			await issue({ cn: "R", keys: own.keys, ca: true, spki }),
		].sort((a, b) => (hex(a.der) < hex(b.der) ? -1 : 1));
		const [first, last] = anchors as [Issued, Issued];
		const leaf = await issue({ cn: "leaf", by: first });
		const ders = [last.der, first.der];
		expect(chosen(leaf.der, [], anchoring(...ders), 4)).toEqual({
			kind: "chain",
			chain: [leaf.der, first.der],
		});
		expect(chosen(leaf.der, [new Uint8Array(last.der)], anchoring(...ders), 4)).toEqual({
			kind: "chain",
			chain: [leaf.der, last.der],
		});
	});
});
