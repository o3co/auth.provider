import { type KeyObject, X509Certificate } from "node:crypto";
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
} from "../../test/authority.ts";
import { chosen } from "../choice.ts";
import { leafUnderN, longExponentChain, ordinaryRoot, outOfShape } from "./fixtures/keys.ts";
import { largeKeys } from "./fixtures/large-keys.ts";

/** What a choice gives, as its kind and the CNs of the chain chosen, by their DER. */
const pickOf = (leaf: Issued, sent: readonly Issued[], anchors: readonly Issued[], depth = 4) => {
	const picked = chosen(
		leaf.der,
		sent.map((s) => s.der),
		anchors.map((a) => a.der),
		depth,
	);
	if (picked.kind !== "chain") return picked.kind;
	return picked.chain
		.map((der) => new X509Certificate(der).subject.replace(/^CN=/, ""))
		.join(" > ");
};
/** Whether a key is of the shape the choice verifies under: RSA with an exponent of 64 bits at most, or EC on P-256, P-384 or P-521. */
const cheap = (key: KeyObject) => {
	const details = key.asymmetricKeyDetails;
	if (key.asymmetricKeyType === "rsa" || key.asymmetricKeyType === "rsa-pss") {
		return (details?.publicExponent ?? 0n) < 1n << 64n;
	}
	return (
		key.asymmetricKeyType === "ec" &&
		["prime256v1", "secp384r1", "secp521r1"].includes(details?.namedCurve ?? "")
	);
};
/** The keys signatures were checked under while `run` ran. */
const checksUnder = (run: () => void): KeyObject[] => {
	const verify = vi.spyOn(X509Certificate.prototype, "verify");
	try {
		run();
		return verify.mock.calls.map(([key]) => key);
	} finally {
		verify.mockRestore();
	}
};
/** One signed as `cn` by keys whose issuer is named `issuerCn`, as a client could make them. */
const signedBy = (cn: string, issuerCn: string, by: Issued, more = {}) =>
	issue({ cn, by: { ...by, cn: issuerCn }, ca: true, ...more });
/**
 * A leaf and `count` certificates sent, all named alike, so each sent is a candidate issuer of every
 * certificate; 4 to a key of the 4 `keys`, so none has more than 4 issuers.
 */
const alike = async (count: number, keys: readonly Keys[]) => {
	const by = (k: Keys) => ({ cn: "N", keys: k }) as Issued;
	const sent: Uint8Array[] = [];
	for (let i = 0; sent.length < count; i++) {
		const own = keys[Math.floor(i / 4) % 4] as Keys;
		const next = keys[(Math.floor(i / 4) + 1) % 4] as Keys;
		sent.push((await issue({ cn: "N", keys: own, by: by(next), ca: true })).der);
	}
	const leaf = (await issue({ cn: "leaf", by: by(keys[0] as Keys) })).der;
	return { leaf, sent };
};

describe("choosing a path", () => {
	it("takes no edge node does not read as issued, though its key identifier and signature match: a self-issued one named apart", async () => {
		const root = await issue({ cn: "B", ca: true, keyIds: true });
		// Subject and issuer "A", its key identifier B's, signed by B: node's checkIssued says no.
		const posing = await issue({ cn: "A", issuerName: "A", by: root, ca: true, keyIds: true });
		const leaf = await issue({ cn: "leaf", by: posing, keyIds: true });
		expect(pickOf(leaf, [posing], [root])).toBe("path");
		const named = await issue({ cn: "A", by: root, ca: true, keyIds: true });
		const under = await issue({ cn: "leaf", by: named, keyIds: true });
		expect(pickOf(under, [named], [root])).toBe("leaf > A > B");
	});

	it("ends on a cycle of two issuers with no anchor, and takes the root a cycle also reaches", async () => {
		const root = await issue({ cn: "R", ca: true });
		const y = await issue({ cn: "Y", ca: true });
		const x = await signedBy("X", "Y", y);
		const yByX = await signedBy("Y", "X", { ...x, keys: x.keys });
		const leaf = await issue({ cn: "leaf", by: x });
		const started = performance.now();
		expect(pickOf(leaf, [x, yByX], [root])).toBe("path");
		expect(performance.now() - started).toBeLessThan(1000);
		const yByRoot = await signedBy("Y", "R", root, { keys: y.keys });
		expect(pickOf(leaf, [x, yByX, yByRoot], [root])).toBe("leaf > X > Y > R");
	});

	it("takes no certificate with more than four issuers, nor more than ten sent, or the intermediates allowed and one more", async () => {
		const root = await issue({ cn: "R", ca: true });
		const first = await issue({ cn: "I", by: root, ca: true });
		const leaf = await issue({ cn: "leaf", by: first });
		// The same issuer, name and key, issued again: each an edge.
		const again = (n: number) =>
			Promise.all(
				Array.from({ length: n }, () => issue({ cn: "I", by: root, ca: true, keys: first.keys })),
			);
		expect(pickOf(leaf, [first, ...(await again(3))], [root])).toBe("leaf > I > R");
		expect(pickOf(leaf, [first, ...(await again(4))], [root])).toBe("path");
		const padding = await Promise.all(Array.from({ length: 9 }, (_, n) => issue({ cn: `p${n}` })));
		expect(pickOf(leaf, [first, ...padding], [root])).toBe("leaf > I > R");
		const more = await issue({ cn: "p9" });
		expect(pickOf(leaf, [first, ...padding, more], [root])).toBe("path");
		// With 14 intermediates allowed, a client may send 15.
		const extra = await Promise.all(Array.from({ length: 4 }, (_, n) => issue({ cn: `q${n}` })));
		const fifteen = [first, ...padding, more, ...extra];
		expect(pickOf(leaf, fifteen, [root], 14)).toBe("leaf > I > R");
		expect(pickOf(leaf, [...fifteen, await issue({ cn: "q4" })], [root], 14)).toBe("path");
	});

	it.each([
		[10, 4],
		[15, 14],
	])(
		"checks at most 4 signatures for each certificate a path may hold short of its anchor, then finds no path: %i sent where %i intermediates are allowed",
		async (count, allowed) => {
			const keys = await Promise.all([ecKeys(), ecKeys(), ecKeys(), ecKeys()]);
			const { leaf, sent } = await alike(count, keys);
			const checked = checksUnder(() =>
				expect(chosen(leaf, sent, [ordinaryRoot], allowed)).toEqual({ kind: "path" }),
			);
			expect(checked).toHaveLength(4 * (allowed + 1));
		},
	);

	it("takes a chain as deep as allowed, one check a certificate", async () => {
		const root = await issue({ cn: "R", ca: true });
		const chain = [root];
		for (const cn of ["I1", "I2", "I3", "I4"]) {
			chain.push(await issue({ cn, by: chain.at(-1) as Issued, ca: true }));
		}
		const leaf = await issue({ cn: "leaf", by: chain.at(-1) as Issued });
		const sent = chain.slice(1).reverse();
		const checked = checksUnder(() =>
			expect(pickOf(leaf, sent, [root])).toBe("leaf > I4 > I3 > I2 > I1 > R"),
		);
		expect(checked).toHaveLength(5);
	});

	it("checks the 4 signatures allowed with no intermediate, takes the anchor the fourth finds, and looks past one not an issuer", async () => {
		const root = await issue({ cn: "R", ca: true });
		const leaf = await issue({ cn: "leaf", by: root });
		// Named as the leaf's issuer, over other keys: each takes a check and fails it.
		const wrong = await Promise.all(Array.from({ length: 4 }, () => issue({ cn: "R", ca: true })));
		const apart = await issue({ cn: "O", ca: true });
		// Sent copies of the anchors set the order they are checked in.
		const fourth = [...wrong.slice(0, 3), root, apart];
		const checked = checksUnder(() => expect(pickOf(leaf, fourth, fourth, 0)).toBe("leaf > R"));
		expect(checked).toHaveLength(4);
		const fifth = [...wrong, root, apart];
		expect(pickOf(leaf, fifth, fifth, 0)).toBe("path");
		// The anchor found fourth does not end the round: a fifth candidate would take a fifth check.
		const after = [...wrong.slice(0, 3), root, wrong[3] as Issued];
		expect(pickOf(leaf, after, after, 0)).toBe("path");
	});

	it("looks past an RSA edge of another length after the last check allowed: it takes none", async () => {
		const root = await issue({ cn: "R", ca: true, keys: await rsaKeys(2048) });
		const leaf = await issue({ cn: "leaf", by: root });
		// Named as the leaf's issuer over other 2048-bit keys: each takes a check and fails it.
		const wrong = await Promise.all(
			Array.from({ length: 3 }, async () =>
				issue({ cn: "R", ca: true, keys: await rsaKeys(2048) }),
			),
		);
		// Named so too, over a 1024-bit key: its signatures are 128 octets, the leaf's 256.
		const short = await issue({ cn: "R", ca: true, keys: await rsaKeys(1024) });
		const order = [...wrong, root, short];
		const checked = checksUnder(() => expect(pickOf(leaf, order, order, 0)).toBe("leaf > R"));
		expect(checked).toHaveLength(4);
	});

	it("checks no RSA signature not as long as its issuer's modulus, and such an edge spends none of the checks", async () => {
		const root = await issue({ cn: "R", ca: true, keys: await rsaKeys(2048) });
		const leaf = await issue({ cn: "leaf", by: root });
		// Named as the leaf's issuer, over a 1024-bit key: its signatures are 128 octets, the leaf's 256.
		const small = await rsaKeys(1024);
		const named = await Promise.all(
			Array.from({ length: 5 }, () => issue({ cn: "R", ca: true, keys: small })),
		);
		const checked = checksUnder(() => expect(pickOf(leaf, named, [root], 0)).toBe("leaf > R"));
		expect(checked).toHaveLength(1);
	});

	it("takes no edge whose RSA-PSS signature runs short of the modulus, under a key RSA-PSS's own identifier names, and checks none", async () => {
		const keys = await pssKeys("SHA-256");
		const root = await issue({ cn: "R", ca: true, keys, spki: await spkiAsPss(keys) });
		expect(new X509Certificate(root.der).publicKey.asymmetricKeyType).toBe("rsa-pss");
		const leaf = await issue({ cn: "leaf", by: root });
		const whole = leaf.certificate.signatureValue.valueBlock.valueHexView;
		expect(whole).toHaveLength(256);
		expect(checksUnder(() => expect(pickOf(leaf, [], [root])).toBe("leaf > R"))).toHaveLength(1);
		// One octet left out, as a signer that drops a leading zero writes it.
		leaf.certificate.signatureValue = new asn1js.BitString({ valueHex: whole.slice(1) });
		const short = new Uint8Array(leaf.certificate.toSchema(false).toBER(false));
		const checked = checksUnder(() =>
			expect(chosen(short, [], [root.der], 4)).toEqual({ kind: "path" }),
		);
		expect(checked).toEqual([]);
	});

	it("counts a modulus's octets rounded up: a 2047-bit key's signatures have 256", async () => {
		const root = await issue({ cn: "R", ca: true, keys: await rsaKeys(2047) });
		const leaf = await issue({ cn: "leaf", by: root });
		expect(leaf.certificate.signatureValue.valueBlock.valueHexView).toHaveLength(256);
		expect(pickOf(leaf, [], [root])).toBe("leaf > R");
	});

	it("takes issuers in the order sent, then the anchors in DER order, whatever order they are configured in", async () => {
		const root = await issue({ cn: "R", ca: true });
		// Two intermediates alike but for their serials: each issues the leaf.
		const one = await issue({ cn: "I", by: root, ca: true });
		const two = await issue({ cn: "I", by: root, ca: true, keys: one.keys });
		const leaf = await issue({ cn: "leaf", by: one });
		const via = (picked: ReturnType<typeof chosen>) => picked.kind === "chain" && picked.chain[1];
		expect(via(chosen(leaf.der, [one.der, two.der], [root.der], 4))).toEqual(one.der);
		expect(via(chosen(leaf.der, [two.der, one.der], [root.der], 4))).toEqual(two.der);
		// Two anchors alike but for their serials: each issues the leaf.
		const own = await issue({ cn: "A", ca: true });
		const anchors = [own, await issue({ cn: "A", ca: true, keys: own.keys })];
		const [low, high] = anchors.sort((a, b) => Buffer.compare(a.der, b.der)) as [Issued, Issued];
		const pinned = await issue({ cn: "pinned", by: low });
		const configured = [high.der, low.der];
		expect(via(chosen(pinned.der, [], configured, 4))).toEqual(low.der);
		// A sent copy, its own bytes, is the anchor, and comes first.
		expect(via(chosen(pinned.der, [new Uint8Array(high.der)], configured, 4))).toEqual(high.der);
	});

	it("holds a sent copy of an anchor to no shape: it comes first, though its exponent runs past 64 bits", () => {
		// The first two of the chain share the key that signed the leaf: each issues it.
		const [first, second] = longExponentChain as [Uint8Array, Uint8Array];
		const [low, high] = [first, second].sort(Buffer.compare) as [Uint8Array, Uint8Array];
		const via = (picked: ReturnType<typeof chosen>) => picked.kind === "chain" && picked.chain[1];
		expect(via(chosen(leafUnderN, [], [high, low], 4))).toEqual(low);
		expect(via(chosen(leafUnderN, [new Uint8Array(high)], [high, low], 4))).toEqual(high);
	});

	it("prefers what was sent, in the order sent, and tells a path past the intermediates allowed", async () => {
		const root = await issue({ cn: "R", ca: true });
		const a = await issue({ cn: "a", by: root, ca: true });
		const b = await issue({ cn: "b", by: a, ca: true });
		const leaf = await issue({ cn: "leaf", by: b });
		expect(pickOf(leaf, [b, a], [root])).toBe("leaf > b > a > R");
		expect(pickOf(leaf, [b, a], [root], 1)).toBe("too many intermediates");
		// The root sent as well ends the path there, as the anchor it is.
		expect(pickOf(leaf, [b, a, root], [root])).toBe("leaf > b > a > R");
		expect(chosen(leaf.der, [b.der, new Uint8Array([1, 2])], [root.der], 4)).toEqual({
			kind: "malformed",
		});
	});

	it("finds no path for a leaf that is itself an anchor, as the engine alone found none before", async () => {
		const pinned = await issue({ cn: "client" });
		expect(pickOf(pinned, [], [pinned])).toBe("path");
	});

	it("checks no signature under an RSA key whose public exponent runs past 64 bits: such a sent certificate is no issuer", () => {
		const checked = checksUnder(() =>
			expect(chosen(leafUnderN, longExponentChain, [ordinaryRoot], 4)).toEqual({ kind: "path" }),
		);
		expect(checked.filter((key) => !cheap(key))).toEqual([]);
	});

	it.each(Object.entries(outOfShape))(
		"takes no sent certificate with a key of another shape as an issuer, nor checks a signature under it: %s",
		(_, { issuer, leaf }) => {
			const checked = checksUnder(() =>
				expect(chosen(leaf, [issuer], [ordinaryRoot], 4)).toEqual({ kind: "path" }),
			);
			expect(checked).toEqual([]);
		},
	);

	it("still takes a chain sent beside certificates it takes as no issuer", async () => {
		const root = await issue({ cn: "R", ca: true });
		const first = await issue({ cn: "I", by: root, ca: true });
		const leaf = await issue({ cn: "leaf", by: first });
		const beside = [
			...Object.values(outOfShape).map((one) => one.issuer),
			...longExponentChain.slice(0, 4),
		];
		expect(pickOf(leaf, [], [root])).toBe("path");
		const picked = chosen(leaf.der, [...beside, first.der], [root.der], 4);
		expect(
			picked.kind === "chain" && picked.chain.map((der) => new X509Certificate(der).subject),
		).toEqual(["CN=leaf", "CN=I", "CN=R"]);
	});

	it("holds an anchor to no key shape: the operator chose it", () => {
		const [anchor] = longExponentChain;
		const picked = chosen(leafUnderN, [], [anchor as Uint8Array], 4);
		expect(picked).toEqual({ kind: "chain", chain: [leafUnderN, anchor] });
	});

	it.each(Object.entries(outOfShape).filter(([label]) => label !== "unknownKey"))(
		"holds an anchor's signatures to no RSA length unless its key is RSA: %s",
		(_, { issuer, leaf }) => {
			expect(chosen(leaf, [], [issuer], 4)).toEqual({ kind: "chain", chain: [leaf, issuer] });
		},
	);
});

describe("a choice's cost under the largest keys that fit the request's headers", () => {
	// Base64 DER, the most compact form a proxy forwards a chain in; Node's default for all headers together.
	const sizeOf = (ders: readonly Uint8Array[]) =>
		ders.reduce((n, der) => n + Buffer.from(der).toString("base64").length, 0);
	const p521 = async () =>
		(await globalThis.crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-521" }, true, [
			"sign",
			"verify",
		])) as Keys;
	/** `count` certificates named apart, filling `room` characters of base64 between them with long issuer names. */
	const longNamed = async (count: number, room: number) => {
		const plain = (await issue({ cn: "F00" })).der.length;
		// A one-entry RDN of a one-letter CN takes 12 octets; 2 spare for longer lengths.
		const rdns = Math.floor((Math.floor(room / count / 4) * 3 - plain) / 12) - 2;
		const cn = new pkijs.AttributeTypeAndValue({
			type: "2.5.4.3",
			value: new asn1js.Utf8String({ value: "x" }),
		});
		// pkijs writes its entries as one RDN; as many RDNs, the name is written out here.
		const name = new asn1js.Sequence({
			value: Array.from({ length: rdns }, () => new asn1js.Set({ value: [cn.toSchema()] })),
		});
		const issuer = pkijs.RelativeDistinguishedNames.fromBER(name.toBER(false));
		return Promise.all(
			Array.from({ length: count }, async (_, i) => {
				const one = pkijs.Certificate.fromBER((await issue({ cn: `F${10 + i}` })).der);
				one.issuer = issuer;
				return new Uint8Array(one.toSchema(true).toBER(false));
			}),
		);
	};
	const spent = async (leaf: Uint8Array, sent: Uint8Array[], allowed: number, label: string) => {
		expect(sizeOf([leaf, ...sent])).toBeLessThanOrEqual(16 * 1024);
		const started = performance.now();
		const checked = checksUnder(() =>
			expect(chosen(leaf, sent, [ordinaryRoot], allowed).kind).toBe("path"),
		);
		const ms = performance.now() - started;
		expect(checked).toHaveLength(4 * (allowed + 1));
		expect(ms).toBeLessThan(1000);
		console.log(
			JSON.stringify({
				choice: label,
				sent: sent.length,
				checks: checked.length,
				ms: Math.round(ms),
			}),
		);
	};

	it.each([
		[10, 4],
		[15, 14],
	])(
		"checks at most 4 signatures a certificate under P-521: %i sent where %i intermediates are allowed",
		async (count, allowed) => {
			const { leaf, sent } = await alike(count, [
				await p521(),
				await p521(),
				await p521(),
				await p521(),
			]);
			await spent(leaf, sent, allowed, `p521-${count}`);
		},
	);

	it.each([
		[4, 6, 4],
		[12, 3, 14],
	])(
		"checks at most 4 signatures a certificate under P-521, the rest of the headers filled with certificates of long names: %i alike and %i more where %i intermediates are allowed",
		async (count, more, allowed) => {
			const { leaf, sent } = await alike(count, [
				await p521(),
				await p521(),
				await p521(),
				await p521(),
			]);
			const filled = [...sent, ...(await longNamed(more, 16 * 1024 - sizeOf([leaf, ...sent])))];
			expect(sizeOf([leaf, ...filled])).toBeGreaterThan(15 * 1024);
			await spent(leaf, filled, allowed, `p521-${count}-filled-${more}`);
		},
	);

	it.each(Object.entries(largeKeys))(
		"checks at most 4 signatures a certificate: %s, within Node's 16 KiB of headers",
		(label, { leaf, sent }) => {
			expect(sizeOf([leaf, ...sent])).toBeLessThanOrEqual(16 * 1024);
			const started = performance.now();
			const checked = checksUnder(() =>
				expect(chosen(leaf, sent, [ordinaryRoot], 4)).toEqual({ kind: "path" }),
			);
			const ms = performance.now() - started;
			expect(checked).toHaveLength(Math.min((sent.length + 1) * sent.length, 4 * (4 + 1)));
			expect(ms).toBeLessThan(1000);
			console.log(
				JSON.stringify({
					choice: label,
					sent: sent.length,
					checks: checked.length,
					ms: Math.round(ms),
				}),
			);
		},
	);
});
