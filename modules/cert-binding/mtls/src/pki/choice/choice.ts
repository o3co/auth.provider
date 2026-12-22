import { type KeyObject, X509Certificate } from "node:crypto";
import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import { decoded } from "../der.ts";

/**
 * The most certificates sent short of a path's intermediates, and issuers to one certificate; as
 * many signatures checked for each certificate a path may hold short of its anchor.
 */
const most = { sent: 10, edges: 4 } as const;

/** A certificate as a choice reads it: its DER, that DER as a key, node's reading, and its signature's octets. */
interface Read {
	readonly der: Uint8Array;
	readonly key: string;
	readonly x509: X509Certificate;
	readonly signed: number;
}

/** A candidate issuer: the certificate, the public key its signatures are checked under, and an RSA modulus's octets. */
interface Candidate extends Read {
	readonly publicKey: KeyObject;
	readonly octets: number | undefined;
}

/** The longest RSA public exponent a sent issuer's key may have, in bits: what OpenSSL holds above 3072-bit moduli. */
const exponentBits = 64;

const rsa = ["1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10"];
const ec = "1.2.840.10045.2.1";
/** P-256, P-384 and P-521: the curves the path's engine verifies. */
const engineCurves = ["1.2.840.10045.3.1.7", "1.3.132.0.34", "1.3.132.0.35"];
/** The other keys a leaf may sign with: Ed25519, Ed448, ML-DSA-44, -65 and -87, and the 12 of SLH-DSA. */
const signing = [
	"1.3.101.112",
	"1.3.101.113",
	...Array.from({ length: 15 }, (_, i) => `2.16.840.1.101.3.4.3.${17 + i}`),
];

/** The keys node may read a certificate over, by its key's algorithm and the curve an EC key names. */
type Keys = (algorithm: string, curve: string | undefined) => boolean;
/** A sent certificate's: RSA, RSA-PSS, and EC on a curve the path's engine verifies. */
const sentKeys: Keys = (algorithm, curve) =>
	rsa.includes(algorithm) || (algorithm === ec && engineCurves.includes(curve ?? ""));
/** The leaf's: RSA, RSA-PSS, EC on a named curve, Ed25519, Ed448, ML-DSA and SLH-DSA. */
const leafKeys: Keys = (algorithm, curve) =>
	rsa.includes(algorithm) ||
	(algorithm === ec && curve !== undefined) ||
	signing.includes(algorithm);
/** An anchor's: any, the operator's choice. */
const anyKey: Keys = () => true;

/**
 * The key a candidate's signatures are checked under; none where node cannot read it, or where a sent
 * certificate's RSA public exponent runs past 64 bits. An anchor is the operator's, held to no shape.
 */
function keyOf(one: Read, anchor: boolean): KeyObject | undefined {
	let key: KeyObject;
	try {
		key = one.x509.publicKey;
	} catch {
		return undefined;
	}
	if (anchor) return key;
	// Node read RSA, RSA-PSS and EC on the engine's curves alone; an EC key has no exponent.
	const exponent = key.asymmetricKeyDetails?.publicExponent;
	return exponent === undefined || exponent < 1n << BigInt(exponentBits) ? key : undefined;
}

/** The candidate, where its key is one a choice checks signatures under. */
function candidateOf(one: Read, anchor: boolean): Candidate | undefined {
	const publicKey = keyOf(one, anchor);
	if (!publicKey) return undefined;
	const rsaKey = publicKey.asymmetricKeyType === "rsa" || publicKey.asymmetricKeyType === "rsa-pss";
	const bits = publicKey.asymmetricKeyDetails?.modulusLength ?? 0;
	return { ...one, publicKey, octets: rsaKey ? Math.ceil(bits / 8) : undefined };
}

/**
 * A certificate read by pkijs, then by node where `keys` take its key: `unlisted` where they do
 * not, which node never reads; `malformed` for what is not a certificate as both read it.
 */
function readOf(der: Uint8Array, keys: Keys): Read | "malformed" | "unlisted" {
	const parsed = decoded(der, (schema) => new pkijs.Certificate({ schema }));
	if (!parsed) return "malformed";
	const { algorithmId, algorithmParams } = parsed.subjectPublicKeyInfo.algorithm;
	const curve =
		algorithmParams instanceof asn1js.ObjectIdentifier ? algorithmParams.getValue() : undefined;
	if (!keys(algorithmId, curve)) return "unlisted";
	const signed = parsed.signatureValue.valueBlock.valueHexView.byteLength;
	try {
		return { der, key: Buffer.from(der).toString("hex"), x509: new X509Certificate(der), signed };
	} catch {
		return "malformed";
	}
}

const byDer = (a: Read, b: Read) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0);

/** The chain chosen: the leaf, its intermediates and one anchor; or why none was. */
export type Chosen =
	| { readonly kind: "chain"; readonly chain: readonly Uint8Array[] }
	| { readonly kind: "malformed" | "path" | "too many intermediates" };

/**
 * The shallowest chain from the leaf to an anchor, breadth first, through what the client sent,
 * within the card's bounds. An issuer is one node takes as its issuer (`checkIssued`) whose key
 * verifies its signature: a sent one only where node reads it (`sentKeys`) and checks it at an
 * ordinary cost (`keyOf`). A leaf node does not read (`leafKeys`) is malformed. Where a choice would
 * check more than 4 signatures for each certificate a path may hold short of its anchor, it finds no
 * path. Issuers sent come first, in the order sent, then the anchors, in DER order.
 */
export function chosen(
	leaf: Uint8Array,
	sent: readonly Uint8Array[],
	anchors: readonly Uint8Array[],
	maxIntermediates: number,
): Chosen {
	if (sent.length > Math.max(most.sent, maxIntermediates + 1)) return { kind: "path" };
	const start = readOf(leaf, leafKeys);
	if (typeof start === "string") return { kind: "malformed" };
	const trusted = anchors.map((der) => readOf(der, anyKey));
	if (trusted.some((one) => typeof one === "string")) return { kind: "malformed" };
	const fromAnchors = (trusted as Read[]).sort(byDer);
	const anchorOf = new Map(fromAnchors.map((anchor) => [anchor.key, anchor]));
	// A sent copy of an anchor is the anchor.
	const offered = sent.map(
		(der) => anchorOf.get(Buffer.from(der).toString("hex")) ?? readOf(der, sentKeys),
	);
	if (offered.includes("malformed")) return { kind: "malformed" };
	// One node never read is no issuer.
	const fromClient = offered.filter((one) => typeof one !== "string");
	// A certificate, by DER, is one candidate.
	const candidates = [
		...new Map(
			[
				...fromClient.map((one) => candidateOf(one, anchorOf.has(one.key))),
				...fromAnchors.map((one) => candidateOf(one, true)),
			]
				.filter((one) => one !== undefined)
				.map((one) => [one.key, one]),
		).values(),
	];
	const visited = new Set([start.key]);
	// Whether an issuer was left for lying past the intermediates allowed.
	let cut = false;
	// The signatures this choice may still check.
	let checks = most.edges * (maxIntermediates + 1);
	const queue: (readonly Read[])[] = [[start]];
	for (let path = queue.shift(); path; path = queue.shift()) {
		const node = path.at(-1) as Read;
		const issuers: Candidate[] = [];
		for (const issuer of candidates) {
			if (!node.x509.checkIssued(issuer.x509)) continue;
			// An RSA signature of other than the modulus's octets is invalid before any check (RFC 8017 §8.1.2, §8.2.2).
			if (issuer.octets !== undefined && node.signed !== issuer.octets) continue;
			if (checks === 0) return { kind: "path" };
			checks -= 1;
			if (node.x509.verify(issuer.publicKey)) issuers.push(issuer);
		}
		if (issuers.length > most.edges) return { kind: "path" };
		for (const issuer of issuers) {
			if (visited.has(issuer.key)) continue;
			if (anchorOf.has(issuer.key)) {
				return { kind: "chain", chain: [...path, issuer].map((one) => one.der) };
			}
			// The path holds `path.length - 1` intermediates; this one would add another.
			if (path.length > maxIntermediates) {
				cut = true;
				continue;
			}
			visited.add(issuer.key);
			queue.push([...path, issuer]);
		}
	}
	return { kind: cut ? "too many intermediates" : "path" };
}
