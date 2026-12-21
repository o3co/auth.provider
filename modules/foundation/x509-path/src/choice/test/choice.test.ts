import { type KeyObject, X509Certificate } from "node:crypto";
import { getCACertificates } from "node:tls";
import { describe, expect, it, vi } from "vitest";
import { ecKeys, type Issued, issue, type Keys, pssKeys } from "../../testing.ts";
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
	/** Certificates named "N" over the first of the largest keys, signed under P-256: each a candidate issuer of every certificate, and an issuer of none. */
	const largeCandidates = async (count: number) => {
		const spki = new X509Certificate(largestKeys[0] as Uint8Array).publicKey.export({
			type: "spki",
			format: "der",
		});
		const publicKey = await globalThis.crypto.subtle.importKey(
			"spki",
			spki,
			{ name: "RSA-PSS", hash: "SHA-256" },
			true,
			["verify"],
		);
		const signer = { cn: "N", keys: await ecKeys() } as Issued;
		const issued = await Promise.all(
			Array.from({ length: count }, () =>
				issue({
					cn: "N",
					keys: { publicKey, privateKey: signer.keys.privateKey },
					by: signer,
					ca: true,
				}),
			),
		);
		return issued.map((one) => one.der);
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
	/** A leaf, and 31 certificates named "N" in levels of 4 but the last, of 3: each level over one 2048-bit key, signed under RSASSA-PSS by the next level's, the last by a key none holds. */
	const levels = async () => {
		const sizes = [4, 4, 4, 4, 4, 4, 4, 3];
		const keys = await Promise.all(sizes.concat(0).map(() => pssKeys("SHA-256")));
		const by = (at: number) => ({ cn: "N", keys: keys[at] as Keys }) as Issued;
		const issued = await Promise.all(
			sizes.flatMap((size, at) =>
				Array.from({ length: size }, () =>
					issue({ cn: "N", keys: keys[at] as Keys, by: by(at + 1), ca: true }),
				),
			),
		);
		const leaf = await issue({ cn: "leaf", by: by(0) });
		return { leaf: leaf.der, levels: issued.map((one) => one.der) };
	};

	it("chooses an ordinary chain, a full budget, the most a peer may send and a cycle each within a bound, and logs how long", async () => {
		const extra = await issue({ cn: "extra root", ca: true });
		const trust = storeAnd(extra);
		const timed = (leaf: Issued, sent: readonly Issued[], depth = 6) => {
			const runs = 20;
			const started = performance.now();
			for (let run = 0; run < runs; run++)
				chosen(
					leaf.der,
					sent.map((s) => s.der),
					trust,
					depth,
				);
			return (performance.now() - started) / runs;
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
		for (const ms of [ordinary, full, deepest, cycle]) expect(ms).toBeLessThan(250);
	});

	it.each([
		[10, 4],
		[15, 14],
	])(
		"checks each certificate sent against each other once under P-521: %i sent where %i intermediates are allowed",
		async (count, allowed) => {
			const keys = await Promise.all(Array.from({ length: 4 }, () => ecKeys("P-521")));
			const by = (k: Keys) => ({ cn: "N", keys: k }) as Issued;
			// Named alike, so each sent is a candidate issuer of every certificate; 4 to a key, so none has more than 4 issuers.
			const sent: Uint8Array[] = [];
			for (let i = 0; sent.length < count; i++) {
				const own = keys[Math.floor(i / 4) % 4] as Keys;
				const next = keys[(Math.floor(i / 4) + 1) % 4] as Keys;
				sent.push((await issue({ cn: "N", keys: own, by: by(next), ca: true })).der);
			}
			const leaf = (await issue({ cn: "leaf", by: by(keys[0] as Keys) })).der;
			const { checked, ms } = measured(`p521-${count}`, leaf, sent, await storeTrust(), allowed);
			expect(checked).toHaveLength((count + 1) * count);
			expect(ms).toBeLessThan(1000);
		},
	);

	it.each([
		[10, 4],
		[15, 14],
	])(
		"checks each certificate sent against each other once under the largest RSA keys a sent issuer may have: %i sent where %i intermediates are allowed",
		async (count, allowed) => {
			const sent = largestKeys.slice(0, count);
			const trust = await storeTrust();
			const { checked, large, ms } = measured(
				`rsa16384-${count}`,
				leafUnderLargest,
				sent,
				trust,
				allowed,
			);
			expect(checked).toHaveLength((count + 1) * count);
			expect(large).toBe(checked.length);
			expect(ms).toBeLessThan(5000);
		},
		20_000,
	);

	it.each([
		[10, 9],
		[15, 14],
	])(
		"checks each certificate sent once at each of the most certificates entered, intermediates the trust holds reached by its own signatures, under the largest RSA keys: %i sent where %i intermediates are allowed",
		async (count, allowed) => {
			const { leaf, levels: held } = await levels();
			const trust = await storeTrust(held);
			const sent = await largeCandidates(count);
			const run = measured(`rsa16384-through-trust-${count}`, leaf, sent, trust, allowed);
			// The leaf and the 31 the trust holds are entered, 32; each checks all sent.
			expect(run.large).toBe(32 * count);
			expect(run.ms).toBeLessThan(5000);
		},
		60_000,
	);

	it.each([10, 15])(
		"checks each certificate sent once at each step of a chain under small keys, beside candidates under the largest RSA keys: %i sent, one to all but one of them large",
		async (count) => {
			const trust = await storeTrust();
			const large = await largeCandidates(count - 1);
			const { leaf, chain } = await pssChain(count - 1);
			const most = { large: 0, ms: 0 };
			for (let k = 1; k < count; k++) {
				const sent = [...large.slice(0, k), ...chain.slice(0, count - k)];
				const run = measured(`rsa16384-beside-pss-${count}-${k}`, leaf, sent, trust, count - 1);
				// The leaf and each small one are entered; each checks all sent.
				const entered = count - k + 1;
				expect(run.checked).toHaveLength(entered * count);
				expect(run.large).toBe(entered * k);
				most.large = Math.max(most.large, run.large);
				most.ms = Math.max(most.ms, Math.round(run.ms));
			}
			console.log(JSON.stringify({ choice: `rsa16384-beside-pss-${count}-most`, ...most }));
			expect(most.ms).toBeLessThan(5000);
		},
		60_000,
	);

	it.each([10, 15])(
		"checks the same arrangement where the leaf and what is sent fit in 16 KiB as base64: %i sent at most",
		async (limit) => {
			const trust = await storeTrust();
			const large = await largeCandidates(5);
			const { leaf, chain } = await pssChain(limit - 1);
			const fits = (ders: readonly Uint8Array[]) =>
				[leaf, ...ders].reduce((n, der) => n + Buffer.from(der).toString("base64").length, 0) <=
				16 * 1024;
			const most = { large: 0, ms: 0 };
			for (let k = 1; k <= large.length && fits(large.slice(0, k)); k++) {
				let small = 0;
				while (k + small < limit && fits([...large.slice(0, k), ...chain.slice(0, small + 1)])) {
					small++;
				}
				const sent = [...large.slice(0, k), ...chain.slice(0, small)];
				const label = `rsa16384-beside-pss-16KiB-${limit}-${k}`;
				const run = measured(label, leaf, sent, trust, sent.length - 1);
				expect(run.size).toBeLessThanOrEqual(16 * 1024);
				expect(run.large).toBe((small + 1) * k);
				most.large = Math.max(most.large, run.large);
				most.ms = Math.max(most.ms, Math.round(run.ms));
			}
			console.log(JSON.stringify({ choice: `rsa16384-beside-pss-16KiB-${limit}-most`, ...most }));
			expect(most.ms).toBeLessThan(5000);
		},
		60_000,
	);
});
