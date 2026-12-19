import { type KeyObject, X509Certificate } from "node:crypto";
import * as pkijs from "pkijs";
import { decoded } from "../der.ts";

/**
 * The most certificates a client may send, short of a path's intermediates, and issuers one
 * certificate may have.
 */
const most = { sent: 10, edges: 4 } as const;

/** A certificate as a choice reads it: its DER, that DER as a key, and node's reading. */
interface Read {
	readonly der: Uint8Array;
	readonly key: string;
	readonly x509: X509Certificate;
}

/** A candidate issuer: the certificate, and the public key its signatures are checked under. */
interface Candidate extends Read {
	readonly publicKey: KeyObject;
}

/** The curves a sent issuer's EC key may be on: those the path's engine verifies. */
const curves = new Set(["prime256v1", "secp384r1", "secp521r1"]);
/** The longest RSA public exponent a sent issuer's key may have, in bits: what OpenSSL holds above 3072-bit moduli. */
const exponentBits = 64;

/**
 * The key a candidate's signatures are checked under; none where node cannot read it, or where a sent
 * certificate's key is of a shape whose check costs more than an ordinary one (an RSA exponent past
 * 64 bits, another curve, another kind). An anchor is the operator's, held to no shape.
 */
function keyOf(one: Read, anchor: boolean): KeyObject | undefined {
	let key: KeyObject;
	try {
		key = one.x509.publicKey;
	} catch {
		return undefined;
	}
	if (anchor) return key;
	const details = key.asymmetricKeyDetails;
	switch (key.asymmetricKeyType) {
		case "rsa":
		case "rsa-pss":
			return details?.publicExponent !== undefined &&
				details.publicExponent < 1n << BigInt(exponentBits)
				? key
				: undefined;
		case "ec":
			return curves.has(details?.namedCurve ?? "") ? key : undefined;
		default:
			return undefined;
	}
}

/** The candidate, where its key is one a choice checks signatures under. */
function candidateOf(one: Read, anchor: boolean): Candidate | undefined {
	const publicKey = keyOf(one, anchor);
	return publicKey && { ...one, publicKey };
}

/** A certificate read; none for anything that is not one, as node and pkijs both read it. */
function readOf(der: Uint8Array): Read | undefined {
	if (!decoded(der, (schema) => new pkijs.Certificate({ schema }))) return undefined;
	try {
		return { der, key: Buffer.from(der).toString("hex"), x509: new X509Certificate(der) };
	} catch {
		return undefined;
	}
}

const byDer = (a: Read, b: Read) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0);

/** The chain chosen: the leaf, its intermediates and one anchor; or why none was. */
export type Chosen =
	| { readonly kind: "chain"; readonly chain: readonly Uint8Array[] }
	| { readonly kind: "malformed" | "path" | "too many intermediates" };

/**
 * The shallowest chain from the leaf to an anchor, breadth first, through what the client sent. An
 * issuer is one node takes as its issuer (`checkIssued`) whose key verifies its signature, a sent one
 * only where its key is of a shape checked at an ordinary cost (`keyOf`); none is
 * entered twice, no certificate may have more than 4 of them, no choice looks more than
 * `maxIntermediates` deep (told so where that alone left an issuer out), and a client sends 10, or
 * the intermediates allowed and one more, at most. Among issuers, those sent come first, in the
 * order sent, then the anchors, in DER order.
 */
export function chosen(
	leaf: Uint8Array,
	sent: readonly Uint8Array[],
	anchors: readonly Uint8Array[],
	maxIntermediates: number,
): Chosen {
	if (sent.length > Math.max(most.sent, maxIntermediates + 1)) return { kind: "path" };
	const start = readOf(leaf);
	const offered = sent.map(readOf);
	const trusted = anchors.map(readOf);
	if (!start || offered.some((one) => !one) || trusted.some((one) => !one)) {
		return { kind: "malformed" };
	}
	const fromClient = offered as Read[];
	const fromAnchors = (trusted as Read[]).sort(byDer);
	const anchorKeys = new Set(fromAnchors.map((anchor) => anchor.key));
	// Each key read once; a sent copy of an anchor is the anchor.
	const candidates = [
		...new Map(
			[
				...fromClient.map((one) => candidateOf(one, anchorKeys.has(one.key))),
				...fromAnchors.map((one) => candidateOf(one, true)),
			]
				.filter((one) => one !== undefined)
				.map((one) => [one.key, one]),
		).values(),
	];
	const visited = new Set([start.key]);
	// Whether an issuer was left for lying past the intermediates allowed.
	let cut = false;
	const queue: (readonly Read[])[] = [[start]];
	for (let path = queue.shift(); path; path = queue.shift()) {
		const node = path.at(-1) as Read;
		const issuers = candidates.filter(
			(issuer) => node.x509.checkIssued(issuer.x509) && node.x509.verify(issuer.publicKey),
		);
		if (issuers.length > most.edges) return { kind: "path" };
		for (const issuer of issuers) {
			if (visited.has(issuer.key)) continue;
			if (anchorKeys.has(issuer.key)) {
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
