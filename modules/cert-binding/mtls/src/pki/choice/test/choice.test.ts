import { type KeyObject, X509Certificate } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { type Issued, issue, type Keys } from "../../test/authority.ts";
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
});

describe("a choice's cost under the largest keys that fit the request's headers", () => {
	it.each([
		[10, 4],
		[15, 14],
	])(
		"checks each certificate sent against each other once under the costliest curve, P-521: %i sent where %i intermediates are allowed",
		async (count, allowed) => {
			const p521 = async () =>
				(await globalThis.crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-521" }, true, [
					"sign",
					"verify",
				])) as Keys;
			const keys = [await p521(), await p521(), await p521(), await p521()];
			const by = (k: Keys) => ({ cn: "N", keys: k }) as Issued;
			// Named alike, so each sent is a candidate issuer of every certificate; 4 to a key, so none has more than 4 issuers.
			const sent: Uint8Array[] = [];
			for (let i = 0; sent.length < count; i++) {
				const own = keys[Math.floor(i / 4) % 4] as Keys;
				const next = keys[(Math.floor(i / 4) + 1) % 4] as Keys;
				sent.push((await issue({ cn: "N", keys: own, by: by(next), ca: true })).der);
			}
			const leaf = (await issue({ cn: "leaf", by: by(keys[0] as Keys) })).der;
			const size = [leaf, ...sent].reduce(
				(n, der) => n + Buffer.from(der).toString("base64").length,
				0,
			);
			expect(size).toBeLessThanOrEqual(16 * 1024);
			const started = performance.now();
			const checked = checksUnder(() =>
				expect(chosen(leaf, sent, [ordinaryRoot], allowed).kind).toBe("path"),
			);
			const ms = performance.now() - started;
			expect(checked).toHaveLength((count + 1) * count);
			expect(ms).toBeLessThan(1000);
			console.log(
				JSON.stringify({ choice: `p521-${count}`, checks: checked.length, ms: Math.round(ms) }),
			);
		},
	);

	it.each(Object.entries(largeKeys))(
		"checks each certificate sent against each other once: %s, within Node's 16 KiB of headers",
		(label, { leaf, sent }) => {
			// Base64 DER, the most compact form a proxy forwards a chain in; Node's default for all headers together.
			const size = [leaf, ...sent].reduce(
				(n, der) => n + Buffer.from(der).toString("base64").length,
				0,
			);
			expect(size).toBeLessThanOrEqual(16 * 1024);
			const started = performance.now();
			const checked = checksUnder(() =>
				expect(chosen(leaf, sent, [ordinaryRoot], 4)).toEqual({ kind: "path" }),
			);
			const ms = performance.now() - started;
			expect(checked).toHaveLength((sent.length + 1) * sent.length);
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
