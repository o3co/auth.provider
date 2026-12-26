import { type KeyObject, X509Certificate } from "node:crypto";
import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import { decoded, oid, parsedExtension } from "../der.ts";

/** The most sent short of a path's intermediates, issuers to one certificate, certificates looked at, and intermediates. */
const most = { sent: 10, edges: 4, looked: 32, intermediates: 14 } as const;

/** A certificate as a choice reads it: its DER and key, node's reading, its signature's octets, and what an issuer is found by. */
interface Read {
	readonly der: Uint8Array;
	readonly key: string;
	readonly x509: X509Certificate;
	readonly signed: number;
	readonly subject: string;
	readonly issuer: string;
	readonly ski?: string;
	readonly aki?: string;
}

/** A certificate an issuer may be: read, the public key its signatures are checked under, and an RSA modulus's octets. */
interface Candidate extends Read {
	readonly publicKey: KeyObject;
	readonly octets: number | undefined;
}

/** The longest RSA public exponent a sent issuer's public key may have, in bits: what OpenSSL holds above 3072-bit moduli. */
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
/** A trusted certificate's: any, the caller's choice. */
const anyKey: Keys = () => true;

/** The certificate as an issuer, its public key read; none where node cannot read the public key. */
function candidateOf(one: Read): Candidate | undefined {
	let publicKey: KeyObject;
	try {
		publicKey = one.x509.publicKey;
	} catch {
		return undefined;
	}
	const isRsa = publicKey.asymmetricKeyType === "rsa" || publicKey.asymmetricKeyType === "rsa-pss";
	const bits = publicKey.asymmetricKeyDetails?.modulusLength ?? 0;
	return { ...one, publicKey, octets: isRsa ? Math.ceil(bits / 8) : undefined };
}

/** Whether a public key node read under `sentKeys` is of the bounded shape a sent issuer's must be: an RSA exponent of 64 bits at most; an EC key has none. */
function inShape(publicKey: KeyObject): boolean {
	const exponent = publicKey.asymmetricKeyDetails?.publicExponent;
	return exponent === undefined || exponent < 1n << BigInt(exponentBits);
}

const hex = (bytes: Uint8Array | ArrayBuffer) => Buffer.from(new Uint8Array(bytes)).toString("hex");

/** A certificate read by pkijs, then by node where `keys` take its key: else `unlisted`, node never reading it. */
function readOf(der: Uint8Array, keys: Keys, key = hex(der)): Read | "malformed" | "unlisted" {
	const cert = decoded(der, (schema) => new pkijs.Certificate({ schema }));
	if (!cert) return "malformed";
	const { algorithmId, algorithmParams } = cert.subjectPublicKeyInfo.algorithm;
	const curve =
		algorithmParams instanceof asn1js.ObjectIdentifier ? algorithmParams.getValue() : undefined;
	if (!keys(algorithmId, curve)) return "unlisted";
	let x509: X509Certificate;
	try {
		x509 = new X509Certificate(der);
	} catch {
		return "malformed";
	}
	const ski = parsedExtension<asn1js.OctetString>(cert, oid.subjectKeyIdentifier);
	const aki = parsedExtension<pkijs.AuthorityKeyIdentifier>(cert, oid.authorityKeyIdentifier);
	return {
		der,
		key,
		x509,
		signed: cert.signatureValue.valueBlock.valueHexView.byteLength,
		// The names as written, byte for byte: what an issuer is indexed and found by.
		subject: hex(cert.subject.toSchema().toBER(false)),
		issuer: hex(cert.issuer.toSchema().toBER(false)),
		...(ski instanceof asn1js.OctetString ? { ski: hex(ski.valueBlock.valueHexView) } : {}),
		...(aki?.keyIdentifier ? { aki: hex(aki.keyIdentifier.valueBlock.valueHexView) } : {}),
	};
}

declare const trusted: unique symbol;
/** The anchors and intermediates a caller trusts, read once; only `choice` reads it. */
export type Trust = { readonly [trusted]: true };

/**
 * What a trust holds: its anchors' keys, every certificate by its key, and those whose public key node
 * reads indexed by key identifier and subject.
 */
interface Held {
	readonly anchors: ReadonlySet<string>;
	/** Every certificate by its key, as an issuer, or none where node cannot read its public key: a sent copy of one is the trust's. */
	readonly byKey: ReadonlyMap<string, Candidate | undefined>;
	/** Every certificate, in DER order: asked in turn where the index finds no issuer. */
	readonly all: readonly Candidate[];
	readonly bySki: ReadonlyMap<string, readonly Candidate[]>;
	readonly bySubject: ReadonlyMap<string, readonly Candidate[]>;
}

const byDer = (a: Read, b: Read) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0);

const indexed = (all: readonly Candidate[], keyOf: (read: Candidate) => string | undefined) => {
	const index = new Map<string, Candidate[]>();
	for (const read of all) {
		const key = keyOf(read);
		if (key !== undefined) index.set(key, [...(index.get(key) ?? []), read]);
	}
	return index;
};

/**
 * The trust a path is chosen within: the anchors, and intermediates a peer may leave out. Every one
 * must be a certificate, and, with `selfSignedAnchorsOnly`, every anchor self-signed; else TypeError.
 * Each certificate and its public key are read here, once, a copy given again the same one, and held to
 * neither list nor shape: the caller chose it. A public key node cannot read is no issuer.
 */
export function trustOf(given: {
	readonly anchors: readonly Uint8Array[];
	readonly intermediates?: readonly Uint8Array[];
	readonly selfSignedAnchorsOnly: boolean;
}): Trust {
	const read = (der: Uint8Array) => {
		const one = readOf(der, anyKey);
		if (typeof one === "string") throw new TypeError("a trusted certificate that is not one");
		return one;
	};
	const anchors = given.anchors.map(read);
	const byKey = new Map<string, Candidate | undefined>();
	for (const one of [...anchors, ...(given.intermediates ?? []).map(read)]) {
		if (!byKey.has(one.key)) byKey.set(one.key, candidateOf(one));
	}
	if (given.selfSignedAnchorsOnly) {
		for (const anchor of anchors) {
			const publicKey = byKey.get(anchor.key)?.publicKey;
			if (!anchor.x509.checkIssued(anchor.x509) || !publicKey || !anchor.x509.verify(publicKey)) {
				throw new TypeError("an anchor that is not self-signed");
			}
		}
	}
	// In DER order, so a choice among them is always the same.
	const all = [...byKey.values()].filter((one) => one !== undefined).sort(byDer);
	const held: Held = Object.freeze({
		anchors: new Set(anchors.map((anchor) => anchor.key)),
		byKey,
		all,
		bySki: indexed(all, (one) => one.ski),
		bySubject: indexed(all, (one) => one.subject),
	});
	return held as unknown as Trust;
}

/** The chain chosen: the leaf, its intermediates and one anchor; or why none was. */
export type Chosen =
	| { readonly kind: "chain"; readonly chain: readonly Uint8Array[] }
	| { readonly kind: "malformed" | "path" | "too many intermediates" };

/**
 * The shallowest chain from the leaf to an anchor, breadth first, through what the peer sent and the
 * trust's certificates, within the card's bounds; past them, no path. An issuer is one node takes as
 * its issuer (`checkIssued`) whose public key verifies its signature, a sent one only of `sentKeys` and
 * `inShape` unless the trust holds it. A leaf not of `leafKeys` is malformed. Issuers sent come first, in
 * the order sent, then the trust's, in DER order. Allowing intermediates outside 0 to 14 is a TypeError.
 */
export function chosen(
	leaf: Uint8Array,
	sent: readonly Uint8Array[],
	given: Trust,
	maxIntermediates: number,
): Chosen {
	const trust = given as unknown as Held;
	if (
		!Number.isInteger(maxIntermediates) ||
		maxIntermediates < 0 ||
		maxIntermediates > most.intermediates
	) {
		throw new TypeError("intermediates allowed outside 0 to 14");
	}
	if (sent.length > Math.max(most.sent, maxIntermediates + 1)) return { kind: "path" };
	const start = readOf(leaf, leafKeys);
	if (typeof start === "string") return { kind: "malformed" };
	// Each certificate sent once, by its DER: the trust's own where it holds one, in its place among those sent.
	const fromPeer = new Map<string, Candidate | undefined>();
	for (const der of sent) {
		const key = hex(der);
		if (fromPeer.has(key)) continue;
		if (trust.byKey.has(key)) {
			fromPeer.set(key, trust.byKey.get(key));
			continue;
		}
		const one = readOf(der, sentKeys, key);
		if (one === "malformed") return { kind: "malformed" };
		const candidate = one === "unlisted" ? undefined : candidateOf(one);
		fromPeer.set(key, candidate && inShape(candidate.publicKey) ? candidate : undefined);
	}
	const offered = [...fromPeer.values()].filter((one) => one !== undefined);
	// The signatures this choice may still check.
	let checks = most.edges * (maxIntermediates + 1);
	/** A certificate's issuers; none where finding them would check a signature more than allowed. */
	const issuersOf = (node: Read): readonly Candidate[] | undefined => {
		const seen = new Set<string>();
		const issuing = (candidates: readonly Candidate[]) => {
			const issuers: Candidate[] = [];
			for (const issuer of candidates) {
				if (seen.has(issuer.key)) continue;
				seen.add(issuer.key);
				if (!node.x509.checkIssued(issuer.x509)) continue;
				// An RSA signature of other than the modulus's octets is invalid before any check (RFC 8017 §8.1.2, §8.2.2).
				if (issuer.octets !== undefined && node.signed !== issuer.octets) continue;
				if (checks === 0) return undefined;
				checks -= 1;
				if (node.x509.verify(issuer.publicKey)) issuers.push(issuer);
			}
			return issuers;
		};
		const sentIssuers = issuing(offered);
		const found = [
			...(node.aki ? (trust.bySki.get(node.aki) ?? []) : []),
			...(trust.bySubject.get(node.issuer) ?? []),
		].sort(byDer);
		const indexedIssuers = sentIssuers && issuing(found);
		// The index matches a name's DER as written; where it finds none, every one is asked, as node
		// compares names (another string type, say).
		const trusted = indexedIssuers?.length === 0 ? issuing(trust.all) : indexedIssuers;
		return sentIssuers && trusted && [...sentIssuers, ...trusted];
	};
	const visited = new Set([start.key]);
	// Whether an issuer was left for lying past the intermediates allowed.
	let cut = false;
	const queue: (readonly Read[])[] = [[start]];
	for (let path = queue.shift(); path; path = queue.shift()) {
		const node = path.at(-1) as Read;
		const issuers = issuersOf(node);
		if (!issuers || issuers.length > most.edges) return { kind: "path" };
		for (const issuer of issuers) {
			if (visited.has(issuer.key)) continue;
			if (trust.anchors.has(issuer.key)) {
				return { kind: "chain", chain: [...path, issuer].map((one) => one.der) };
			}
			// The path holds `path.length - 1` intermediates; this one would add another.
			if (path.length > maxIntermediates) {
				cut = true;
				continue;
			}
			visited.add(issuer.key);
			if (visited.size > most.looked) return { kind: "path" };
			queue.push([...path, issuer]);
		}
	}
	return { kind: cut ? "too many intermediates" : "path" };
}
