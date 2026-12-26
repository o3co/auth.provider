import { type KeyObject, X509Certificate } from "node:crypto";
import { getCACertificates } from "node:tls";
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
import { chosen, type Trust, trustOf } from "../choice.ts";
import { leafUnderN, longExponentChain, ordinaryRoot, outOfShape } from "./fixtures/keys.ts";
import { largestKeys, leafUnderLargest } from "./fixtures/largest-keys.ts";
import { atEdge, shapeRoot } from "./fixtures/shapes.ts";

/** What a choice gives, as its kind and the CNs of the chain chosen, by their DER. */
const pickOf = (leaf: Issued, sent: readonly Issued[], anchors: readonly Issued[], depth = 4) => {
	const trust = trustOf({ anchors: anchors.map((a) => a.der), selfSignedAnchorsOnly: false });
	const picked = chosen(
		leaf.der,
		sent.map((s) => s.der),
		trust,
		depth,
	);
	if (picked.kind !== "chain") return picked.kind;
	return picked.chain
		.map((der) => new X509Certificate(der).subject.replace(/^CN=/, ""))
		.join(" > ");
};
/** A trust of these anchors alone. */
const anchoring = (...anchors: Uint8Array[]) => trustOf({ anchors, selfSignedAnchorsOnly: false });
const trustedRoot = anchoring(ordinaryRoot);
/** Two of the chain over keys out of shape: the first four are signed under the last four's key. */
const [under, above] = [longExponentChain[0], longExponentChain[4]] as [Uint8Array, Uint8Array];
/** A trust of `above` as the anchor, and `under` as an intermediate. */
const underAbove = () =>
	trustOf({ anchors: [above], intermediates: [under], selfSignedAnchorsOnly: false });
/** Whether a key is of the shape the choice verifies a sent issuer under: RSA with an exponent of 64 bits at most, or EC on P-256, P-384 or P-521. */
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
/** Whether a key is RSA of 16384 bits, the largest modulus OpenSSL takes. */
const largest = (key: KeyObject) => key.asymmetricKeyDetails?.modulusLength === 16384;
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
/** How many times a certificate's public key was read while `run` ran. */
const keyReads = (run: () => void) => {
	const read = vi.spyOn(X509Certificate.prototype, "publicKey", "get");
	try {
		run();
		return read.mock.calls.length;
	} finally {
		read.mockRestore();
	}
};
/** One signed as `cn` by keys whose issuer is named `issuerCn`, as a peer could make them. */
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

	it("finds an anchor without key identifiers whose name is written in another string type than the name below it gives", async () => {
		// The root's name a PrintableString, its intermediate's issuer name a UTF8String: node takes them as one.
		const root = await issue({ cn: "R", ca: true, printableSubject: true });
		const intermediate = await issue({ cn: "I", by: root, ca: true });
		const leaf = await issue({ cn: "leaf", by: intermediate });
		expect(pickOf(leaf, [intermediate], [root])).toBe("leaf > I > R");
		// A name that differs is still no issuer's.
		const other = await issue({ cn: "Q", by: { ...root, cn: "Q" }, ca: true });
		expect(pickOf(await issue({ cn: "leaf", by: other }), [other], [root])).toBe("path");
	});

	it("reads no extension's value, of the leaf, of one sent or of the trust: an issuer is found by its name", async () => {
		const root = await issue({ cn: "root", ca: true, keyIds: true });
		const intermediate = await issue({ cn: "intermediate", by: root, ca: true, keyIds: true });
		const leaf = await issue({ cn: "leaf", by: intermediate, keyIds: true });
		const read = vi.spyOn(pkijs.Extension.prototype, "parsedValue", "get");
		try {
			expect(pickOf(leaf, [intermediate], [root])).toBe("leaf > intermediate > root");
			expect(read).not.toHaveBeenCalled();
		} finally {
			read.mockRestore();
		}
	});
	it("enters 32 certificates at most: past them no path, though the next one's issuer were an anchor and checks were left", async () => {
		const root = await issue({ cn: "root", ca: true });
		// A tree the trust holds: each certificate has issuers of one name and key, told apart by the name above each.
		const trusted: Issued[] = [];
		const under = async (cn: string, count: number, above: (at: number) => Issued) => {
			const keys = await ecKeys();
			const made = await Promise.all(
				Array.from({ length: count }, (_, at) => issue({ cn, keys, ca: true, by: above(at) })),
			);
			trusted.push(...made);
			return made[0] as Issued;
		};
		/** Entered: the leaf, 4, 16 and as many of the third level as `last` names, 4 to each issuer but the last. */
		const entering = async (last: number) => {
			trusted.length = 0;
			const thirds: Issued[] = [];
			for (let at = 0; at < 3; at += 1) {
				thirds.push(await under(`third ${at}`, at < 2 ? 4 : last, () => root));
			}
			const ends = await issue({ cn: "end", ca: true });
			const seconds: Issued[] = [];
			for (let at = 0; at < 4; at += 1) {
				seconds.push(
					await under(`second ${at}`, 4, (i) => (at === 0 ? (thirds[i] ?? ends) : ends)),
				);
			}
			const first = await under("first", 4, (at) => seconds[at] as Issued);
			const leaf = await issue({ cn: "leaf", by: first });
			const trust = trustOf({
				anchors: [root.der],
				intermediates: trusted.map((one) => one.der),
				selfSignedAnchorsOnly: false,
			});
			let kind = "";
			const checks = checksUnder(() => {
				kind = chosen(leaf.der, [], trust, 14).kind;
			}).length;
			return { kind, checks };
		};
		expect(await entering(3)).toEqual({ kind: "chain", checks: 32 });
		expect(await entering(4)).toEqual({ kind: "path", checks: 32 });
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
		const padding = await Promise.all(Array.from({ length: 10 }, (_, n) => issue({ cn: `p${n}` })));
		expect(pickOf(leaf, [first, ...padding], [root])).toBe("path");
		// With 14 intermediates allowed, a peer may send 15.
		const extra = await Promise.all(Array.from({ length: 4 }, (_, n) => issue({ cn: `q${n}` })));
		const fifteen = [first, ...padding, ...extra];
		expect(pickOf(leaf, fifteen, [root], 14)).toBe("leaf > I > R");
		expect(pickOf(leaf, [...fifteen, await issue({ cn: "q4" })], [root], 14)).toBe("path");
		for (const allowed of [15, -1, 1.5])
			expect(() => pickOf(leaf, [], [root], allowed)).toThrow(TypeError);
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
				expect(chosen(leaf, sent, trustedRoot, allowed)).toEqual({ kind: "path" }),
			);
			expect(checked).toHaveLength(4 * (allowed + 1));
		},
	);

	it("counts the checks under the trust's keys too, found by the index or asked in turn", async () => {
		const keys = await Promise.all([ecKeys(), ecKeys(), ecKeys(), ecKeys()]);
		const { leaf, sent } = await alike(10, keys);
		const indexed = trustOf({
			anchors: [ordinaryRoot],
			intermediates: sent,
			selfSignedAnchorsOnly: false,
		});
		const byIndex = checksUnder(() =>
			expect(chosen(leaf, [], indexed, 4)).toEqual({ kind: "path" }),
		);
		expect(byIndex).toHaveLength(20);
		// Named as the leaf's issuer in another string type, so only asking every one finds them.
		const named = await Promise.all(
			Array.from({ length: 5 }, () => issue({ cn: "R", ca: true, printableSubject: true })),
		);
		const under = await issue({ cn: "leaf", by: named[0] as Issued });
		const inTurn = checksUnder(() => expect(pickOf(under, [], named, 0)).toBe("path"));
		expect(inTurn).toHaveLength(4);
	});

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

	it("checks no RSA signature not as long as its issuer's modulus, sent or trusted, and such an edge spends none of the checks", async () => {
		const root = await issue({ cn: "R", ca: true, keys: await rsaKeys(2048) });
		const leaf = await issue({ cn: "leaf", by: root });
		// Named as the leaf's issuer, over a 1024-bit key: its signatures are 128 octets, the leaf's 256.
		const small = await rsaKeys(1024);
		const named = await Promise.all(
			Array.from({ length: 5 }, () => issue({ cn: "R", ca: true, keys: small })),
		);
		const sent = checksUnder(() => expect(pickOf(leaf, named, [root], 0)).toBe("leaf > R"));
		expect(sent).toHaveLength(1);
		const held = checksUnder(() => expect(pickOf(leaf, [], [...named, root], 0)).toBe("leaf > R"));
		expect(held).toHaveLength(1);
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
			expect(chosen(short, [], anchoring(root.der), 4)).toEqual({ kind: "path" }),
		);
		expect(checked).toEqual([]);
	});

	it("counts a modulus's octets rounded up: a 2047-bit key's signatures have 256", async () => {
		const root = await issue({ cn: "R", ca: true, keys: await rsaKeys(2047) });
		const leaf = await issue({ cn: "leaf", by: root });
		expect(leaf.certificate.signatureValue.valueBlock.valueHexView).toHaveLength(256);
		expect(pickOf(leaf, [], [root])).toBe("leaf > R");
	});

	it("goes on past an intermediate the trust holds to its root, and tells a path past the intermediates allowed", async () => {
		const root = await issue({ cn: "R", ca: true });
		const held = await issue({ cn: "I", by: root, ca: true });
		const leaf = await issue({ cn: "leaf", by: held });
		const trust = trustOf({
			anchors: [root.der],
			intermediates: [held.der],
			selfSignedAnchorsOnly: true,
		});
		const picked = chosen(leaf.der, [], trust, 4);
		expect(picked.kind === "chain" && picked.chain.length).toBe(3);
		expect(chosen(leaf.der, [], trust, 0)).toEqual({ kind: "too many intermediates" });
	});

	it("finds no path for a leaf that is itself an anchor, as the engine alone found none before", async () => {
		const pinned = await issue({ cn: "client" });
		expect(pickOf(pinned, [], [pinned])).toBe("path");
	});

	it("checks no signature under an RSA key whose public exponent runs past 64 bits: such a sent certificate is no issuer", () => {
		const trust = anchoring(ordinaryRoot);
		const checked = checksUnder(() =>
			expect(chosen(leafUnderN, longExponentChain, trust, 4)).toEqual({ kind: "path" }),
		);
		expect(checked.filter((key) => !cheap(key))).toEqual([]);
	});

	it.each(Object.entries(outOfShape))(
		"takes no sent certificate with a key of another shape as an issuer, nor checks a signature under it: %s",
		(_, { issuer, leaf }) => {
			const trust = anchoring(ordinaryRoot);
			const checked = checksUnder(() =>
				expect(chosen(leaf, [issuer], trust, 4)).toEqual({ kind: "path" }),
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
		const picked = chosen(leaf.der, [...beside, first.der], anchoring(root.der), 4);
		expect(
			picked.kind === "chain" && picked.chain.map((der) => new X509Certificate(der).subject),
		).toEqual(["CN=leaf", "CN=I", "CN=R"]);
	});

	it("holds what the trust holds to no key shape, an anchor or an intermediate: the caller chose it", () => {
		expect(chosen(leafUnderN, [], anchoring(under), 4)).toEqual({
			kind: "chain",
			chain: [leafUnderN, under],
		});
		expect(chosen(leafUnderN, [], underAbove(), 4)).toEqual({
			kind: "chain",
			chain: [leafUnderN, under, above],
		});
		// A key node cannot read is no issuer, sent or trusted, and refuses no trust.
		const { issuer, leaf } = outOfShape.unknownKey as { issuer: Uint8Array; leaf: Uint8Array };
		expect(chosen(leaf, [issuer], anchoring(issuer), 4)).toEqual({ kind: "path" });
	});

	it.each(Object.entries(outOfShape).filter(([label]) => label !== "unknownKey"))(
		"holds an anchor's signatures to no RSA length unless its key is RSA: %s",
		(_, { issuer, leaf }) => {
			expect(chosen(leaf, [], anchoring(issuer), 4)).toEqual({
				kind: "chain",
				chain: [leaf, issuer],
			});
		},
	);

	it("takes a sent copy of a certificate the trust holds as the trust's, held to no key shape, in its place among those sent", () => {
		expect(chosen(leafUnderN, [under], anchoring(under), 4)).toEqual({
			kind: "chain",
			chain: [leafUnderN, under],
		});
		expect(chosen(leafUnderN, [under, above], underAbove(), 4)).toEqual({
			kind: "chain",
			chain: [leafUnderN, under, above],
		});
		// Two anchors over the key that signed the leaf: the one sent comes first, though later in DER order.
		const [first, later] = [longExponentChain[0], longExponentChain[1]].sort((a, b) =>
			Buffer.compare(a as Uint8Array, b as Uint8Array),
		) as [Uint8Array, Uint8Array];
		expect(chosen(leafUnderN, [later], anchoring(first, later), 4)).toEqual({
			kind: "chain",
			chain: [leafUnderN, later],
		});
	});

	it("takes a sent issuer under an RSASSA-PSS key, a P-384 key or an RSA exponent of 64 bits, and none under one of 65 bits", async () => {
		const trust = anchoring(shapeRoot);
		for (const { issuer, leaf } of [atEdge.rsaPss, atEdge.exponent64]) {
			expect(chosen(leaf, [issuer], trust, 4)).toEqual({
				kind: "chain",
				chain: [leaf, issuer, shapeRoot],
			});
		}
		const { issuer, leaf } = atEdge.exponent65;
		const checked = checksUnder(() =>
			expect(chosen(leaf, [issuer], trust, 4)).toEqual({ kind: "path" }),
		);
		expect(checked).toEqual([]);
		const root = await issue({ cn: "R", ca: true });
		const p384 = await issue({ cn: "N", by: root, ca: true, keys: await ecKeys("P-384") });
		expect(pickOf(await issue({ cn: "leaf", by: p384 }), [p384], [root])).toBe("leaf > N > R");
	});

	it("reads each public key once: a certificate sent twice, or held twice, is one, whether node reads its key or not", () => {
		const trust = anchoring(ordinaryRoot);
		expect(keyReads(() => chosen(leafUnderN, [under, under.slice()], trust, 4))).toBe(1);
		const twice = () =>
			trustOf({ anchors: [under], intermediates: [under.slice()], selfSignedAnchorsOnly: false });
		expect(keyReads(twice)).toBe(1);
		const { issuer, leaf } = outOfShape.unknownKey as { issuer: Uint8Array; leaf: Uint8Array };
		const held = trustOf({
			anchors: [issuer],
			intermediates: [issuer],
			selfSignedAnchorsOnly: false,
		});
		expect(keyReads(() => chosen(leaf, [issuer, issuer.slice()], held, 4))).toBe(0);
	});

	it("refuses, asked for self-signed anchors alone, one that is not", async () => {
		const root = await issue({ cn: "R", ca: true });
		const held = await issue({ cn: "I", by: root, ca: true });
		expect(() => trustOf({ anchors: [held.der], selfSignedAnchorsOnly: true })).toThrow(TypeError);
		expect(() => trustOf({ anchors: [held.der], selfSignedAnchorsOnly: false })).not.toThrow();
		expect(() =>
			trustOf({ anchors: [new Uint8Array([1, 2])], selfSignedAnchorsOnly: false }),
		).toThrow(TypeError);
		// An anchor whose public key node cannot read is not shown self-signed; not asked so, it is no issuer.
		const { issuer } = outOfShape.unknownKey as { issuer: Uint8Array };
		expect(() => trustOf({ anchors: [issuer], selfSignedAnchorsOnly: true })).toThrow(TypeError);
		expect(() => trustOf({ anchors: [issuer], selfSignedAnchorsOnly: false })).not.toThrow();
	});
});

describe("a choice's cost, against the platform's store and one root more", () => {
	const store = getCACertificates("default").map((pem) => new X509Certificate(pem));
	const selfSigned = store.filter((c) => c.checkIssued(c) && c.verify(c.publicKey));
	/** The platform's store, its self-signed certificates the anchors, and this root and these intermediates more. */
	const storeAnd = (extra: Issued, intermediates: readonly Uint8Array[] = []) =>
		trustOf({
			anchors: [...selfSigned.map((c) => new Uint8Array(c.raw)), extra.der],
			intermediates: [
				...store.filter((c) => !selfSigned.includes(c)).map((c) => new Uint8Array(c.raw)),
				...intermediates,
			],
			selfSignedAnchorsOnly: true,
		});
	const storeTrust = async (intermediates: readonly Uint8Array[] = []) =>
		storeAnd(await issue({ cn: "extra root", ca: true }), intermediates);
	/** One choice reaching no anchor: the keys it checked signatures under and how long it took, logged. */
	const measured = (
		label: string,
		leaf: Uint8Array,
		sent: readonly Uint8Array[],
		trust: Trust,
		allowed: number,
	) => {
		const started = performance.now();
		const checked = checksUnder(() => expect(chosen(leaf, sent, trust, allowed).kind).toBe("path"));
		const ms = performance.now() - started;
		const size = [leaf, ...sent].reduce(
			(n, der) => n + Buffer.from(der).toString("base64").length,
			0,
		);
		const large = checked.filter(largest).length;
		console.log(
			JSON.stringify({
				choice: label,
				sent: sent.length,
				base64: size,
				checks: checked.length,
				large,
				ms: Math.round(ms),
			}),
		);
		return { checked, large, size, ms };
	};
	/** A leaf, and certificates named "N" each signed by the next one's 2048-bit key under RSASSA-PSS, the last by a key none holds. */
	const pssChain = async (count: number) => {
		const keys = await Promise.all(Array.from({ length: count + 1 }, () => pssKeys("SHA-256")));
		const by = (at: number) => ({ cn: "N", keys: keys[at] as Keys }) as Issued;
		const chain = await Promise.all(
			keys
				.slice(0, count)
				.map((own, at) => issue({ cn: "N", keys: own, by: by(at + 1), ca: true })),
		);
		const leaf = await issue({ cn: "leaf", by: by(0) });
		return { leaf: leaf.der, chain: chain.map((one) => one.der) };
	};
	it("chooses an ordinary chain, a full budget, the most a peer may send and a cycle each within a bound and well under the checks allowed, and logs how long", async () => {
		const extra = await issue({ cn: "extra root", ca: true });
		const trust = storeAnd(extra);
		const timed = (leaf: Issued, sent: readonly Issued[], depth = 6) => {
			const runs = 20;
			const ders = sent.map((s) => s.der);
			const checks = checksUnder(() => chosen(leaf.der, ders, trust, depth)).length;
			const started = performance.now();
			for (let run = 0; run < runs; run++) chosen(leaf.der, ders, trust, depth);
			return { ms: (performance.now() - started) / runs, checks };
		};
		// Ordinary: a leaf under two intermediates under the root.
		const a = await issue({ cn: "a", by: extra, ca: true });
		const b = await issue({ cn: "b", by: a, ca: true });
		const leaf = await issue({ cn: "leaf", by: b });
		const ordinary = timed(leaf, [b, a]);
		// Full: four issuers at each step, no anchor reached, ten sent.
		const top = await issue({ cn: "top", ca: true });
		const levels = [
			await Promise.all(
				Array.from({ length: 4 }, () => issue({ cn: "m", by: top, ca: true, keys: top.keys })),
			),
		];
		const wide = levels[0] as Issued[];
		const under = await issue({ cn: "leaf", by: wide[0] as Issued });
		const sentWide = [
			...wide,
			...(await Promise.all(Array.from({ length: 6 }, (_, n) => issue({ cn: `w${n}`, ca: true })))),
		];
		const full = timed(under, sentWide);
		// The most a peer may send: fifteen under fourteen intermediates allowed, a chain to no anchor,
		// so every step finds no issuer in the index and asks the whole store.
		const deep: Issued[] = [await issue({ cn: "d14", ca: true })];
		for (let n = 13; n >= 0; n--) {
			deep.unshift(await issue({ cn: `d${n}`, by: deep[0] as Issued, ca: true }));
		}
		const deepest = timed(await issue({ cn: "leaf", by: deep[0] as Issued }), deep, 14);
		// A cycle of two.
		const y = await issue({ cn: "Y", ca: true });
		const x = await signedBy("X", "Y", y);
		const yByX = await signedBy("Y", "X", { ...x, keys: x.keys });
		const cycled = await issue({ cn: "leaf", by: x });
		const cycle = timed(cycled, [x, yByX]);
		console.log(JSON.stringify({ store: store.length, ordinary, full, deepest, cycle }));
		for (const { ms } of [ordinary, full, deepest, cycle]) expect(ms).toBeLessThan(250);
		// One a certificate along a chain; 28 are allowed with six intermediates, 60 with fourteen.
		expect([ordinary, full, deepest, cycle].map(({ checks }) => checks)).toEqual([3, 4, 15, 2]);
	});

	it.each([
		[10, 4],
		[10, 6],
		[15, 14],
	])(
		"checks at most 4 signatures a certificate under P-521: %i sent where %i intermediates are allowed",
		async (count, allowed) => {
			const p521 = () => ecKeys("P-521");
			const keys = await Promise.all([p521(), p521(), p521(), p521()]);
			const { leaf, sent } = await alike(count, keys);
			const trust = await storeTrust();
			const { checked, ms } = measured(`p521-${count}-${allowed}`, leaf, sent, trust, allowed);
			expect(checked).toHaveLength(4 * (allowed + 1));
			expect(ms).toBeLessThan(1000);
		},
	);

	it.each([
		[10, 4],
		[10, 6],
		[15, 14],
	])(
		"checks at most 4 signatures a certificate under the largest RSA keys a sent issuer may have: %i sent where %i intermediates are allowed",
		async (count, allowed) => {
			const sent = largestKeys.slice(0, count);
			const label = `rsa16384-${count}-${allowed}`;
			const run = measured(label, leafUnderLargest, sent, await storeTrust(), allowed);
			expect(run.checked).toHaveLength(4 * (allowed + 1));
			expect(run.large).toBe(run.checked.length);
			expect(run.ms).toBeLessThan(1000);
		},
	);

	it("checks nothing under the largest RSA keys at a chain under small ones: its signatures are shorter than their moduli", async () => {
		const large = largestKeys.slice(0, 5);
		const { leaf, chain } = await pssChain(5);
		const sent = [...large, ...chain];
		const run = measured("rsa16384-beside-pss", leaf, sent, await storeTrust(), 14);
		// The leaf and each small one are entered; each checks the five small ones alone.
		expect(run.checked).toHaveLength(6 * 5);
		expect(run.large).toBe(0);
	});
});
