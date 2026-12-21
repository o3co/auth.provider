import { type KeyObject, X509Certificate } from "node:crypto";
import * as asn1js from "asn1js";
import * as pkijs from "pkijs";
import { decoded, oid, parsedExtension } from "../der.ts";

/**
 * The most certificates a peer may send, short of a path's intermediates, issuers one certificate may
 * have, certificates one choice looks at, and intermediates a caller may allow.
 */
const most = { sent: 10, edges: 4, looked: 32, intermediates: 14 } as const;

/** A certificate as a choice reads it: its DER and key, node's reading, and what an issuer is found by. */
interface Read {
	readonly der: Uint8Array;
	readonly key: string;
	readonly x509: X509Certificate;
	readonly subject: string;
	readonly issuer: string;
	readonly ski?: string;
	readonly aki?: string;
}

/** A certificate an issuer may be: read, and the public key its signatures are checked under. */
interface Candidate extends Read {
	readonly publicKey: KeyObject;
}

/** The curves a sent issuer's EC public key may be on: those the path's engine verifies. */
const curves = new Set(["prime256v1", "secp384r1", "secp521r1"]);
/** The longest RSA public exponent a sent issuer's public key may have, in bits: what OpenSSL holds above 3072-bit moduli. */
const exponentBits = 64;

/**
 * Whether a public key is of the bounded shape a sent issuer's must be: RSA with a public exponent of
 * 64 bits at most, or EC on a curve the engine verifies.
 */
function inShape(publicKey: KeyObject): boolean {
	const details = publicKey.asymmetricKeyDetails;
	switch (publicKey.asymmetricKeyType) {
		case "rsa":
		case "rsa-pss":
			return (
				details?.publicExponent !== undefined && details.publicExponent < 1n << BigInt(exponentBits)
			);
		case "ec":
			return curves.has(details?.namedCurve ?? "");
		default:
			return false;
	}
}

/** The certificate as an issuer, its public key read; none where node cannot read the public key. */
function candidateOf(one: Read): Candidate | undefined {
	try {
		return { ...one, publicKey: one.x509.publicKey };
	} catch {
		return undefined;
	}
}

const hex = (bytes: Uint8Array | ArrayBuffer) => Buffer.from(new Uint8Array(bytes)).toString("hex");

/** A certificate read; none for anything that is not one, as node and pkijs both read it. */
function readOf(der: Uint8Array, key = hex(der)): Read | undefined {
	const cert = decoded(der, (schema) => new pkijs.Certificate({ schema }));
	if (!cert) return undefined;
	let x509: X509Certificate;
	try {
		x509 = new X509Certificate(der);
	} catch {
		return undefined;
	}
	const ski = parsedExtension<asn1js.OctetString>(cert, oid.subjectKeyIdentifier);
	const aki = parsedExtension<pkijs.AuthorityKeyIdentifier>(cert, oid.authorityKeyIdentifier);
	return {
		der,
		key,
		x509,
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
 * no shape: the caller chose it. A public key node cannot read is no issuer.
 */
export function trustOf(given: {
	readonly anchors: readonly Uint8Array[];
	readonly intermediates?: readonly Uint8Array[];
	readonly selfSignedAnchorsOnly: boolean;
}): Trust {
	const read = (der: Uint8Array) => {
		const one = readOf(der);
		if (!one) throw new TypeError("a trusted certificate that is not one");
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
 * trust's certificates. An issuer is one node takes as its issuer (`checkIssued`) whose public key
 * verifies its signature, a sent one only where the trust holds it or its public key is of a bounded
 * shape (`inShape`); none is entered twice, no certificate may have more than 4 of them, no choice looks
 * at more than 32 certificates or more than `maxIntermediates` deep (told so where that alone left an
 * issuer out), and a peer sends 10, or the intermediates allowed and one more, at most. Among issuers,
 * those sent come first, in the order sent, then the trust's, in DER order. Allowing more than 14
 * intermediates, or a count that is not one, is a TypeError.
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
	const start = readOf(leaf);
	// Each certificate sent read once, a copy sent again the same one.
	const offered = new Map<string, Read | undefined>();
	for (const der of sent) {
		const key = hex(der);
		if (!offered.has(key)) offered.set(key, readOf(der, key));
	}
	const read = [...offered.values()];
	if (!start || read.some((one) => one === undefined)) return { kind: "malformed" };
	// A sent copy of a certificate the trust holds is the trust's, held to no shape and not read again, in
	// its place among those sent; any other sent is an issuer only under a public key of bounded shape.
	const fromPeer = (read as Read[]).flatMap((one) => {
		if (trust.byKey.has(one.key)) {
			const held = trust.byKey.get(one.key);
			return held ? [held] : [];
		}
		const candidate = candidateOf(one);
		return candidate && inShape(candidate.publicKey) ? [candidate] : [];
	});
	const issuersOf = (node: Read) => {
		const seen = new Set<string>();
		const keep = (one: Candidate) => {
			if (seen.has(one.key)) return false;
			seen.add(one.key);
			return true;
		};
		const isIssuer = (issuer: Candidate) =>
			node.x509.checkIssued(issuer.x509) && node.x509.verify(issuer.publicKey);
		const found = [
			...(node.aki ? (trust.bySki.get(node.aki) ?? []) : []),
			...(trust.bySubject.get(node.issuer) ?? []),
		].sort(byDer);
		const sent = fromPeer.filter(keep).filter(isIssuer);
		const trusted = found.filter(keep).filter(isIssuer);
		// The index matches a name's DER as written; where it finds none, every one is asked, as node
		// compares names (another string type, say).
		return [...sent, ...(trusted.length > 0 ? trusted : trust.all.filter(keep).filter(isIssuer))];
	};
	const visited = new Set([start.key]);
	// Whether an issuer was left for lying past the intermediates allowed.
	let cut = false;
	const queue: (readonly Read[])[] = [[start]];
	for (let path = queue.shift(); path; path = queue.shift()) {
		const node = path.at(-1) as Read;
		const issuers = issuersOf(node);
		if (issuers.length > most.edges) return { kind: "path" };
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
