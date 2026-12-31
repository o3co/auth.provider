import { z } from "zod";
import { secretProblem } from "../secret/secret.ts";

/** HS256's least secret, in bytes: as long as its hash's output (RFC 7518 §3.2). */
const hs256SecretFloor = 32;

const kid = z
	.string()
	.regex(/^[A-Za-z0-9._~-]{1,128}$/, "kid is 1 to 128 characters of letters, digits and . _ ~ -");
const asymmetric = z.enum([
	"EdDSA",
	"ES256",
	"ES384",
	"RS256",
	"ML-DSA-44",
	"ML-DSA-65",
	"ML-DSA-87",
]);
export type AsymmetricAlg = z.output<typeof asymmetric>;

/** Written as PEM, so a placeholder or a key in another form is refused here, before it is read. */
const privatePem = z.string().regex(/^\s*-----BEGIN [A-Z0-9 ]+-----/, "a PEM");

const signingKid = kid.describe(
	"The key id tokens signed with this key carry, unique in all rings.",
);
const signingAlg =
	"The algorithm the provider signs with. EdDSA and ES256 are deprecated for signing, and warned of at every start.";

const signing = z.discriminatedUnion("alg", [
	z.strictObject({
		kid: signingKid,
		alg: asymmetric.describe(signingAlg),
		"private-key": privatePem.describe("The signing key, as a PKCS8 PEM."),
	}),
	z
		.strictObject({
			kid: signingKid,
			alg: z.literal("HS256").describe(signingAlg),
			secret: z
				.string()
				.describe(
					"The HMAC secret for HS256, its bytes the HMAC key, read as `secret-encoding` names; unset, as hex where the value is whole bytes of hex, else as base64 (64 hex characters are base64 too, so hex is read first). At least 32 bytes, of at least 8 byte values, however read.",
				),
			"secret-encoding": z
				.enum(["hex", "base64", "utf8"])
				.optional()
				.describe(
					"How `secret` is read: `hex`, `base64` (strict) or `utf8`, the text's own bytes, as 0.17 and policy-verifier read it; a value not of the reading named is refused. Unset, hex or else base64.",
				),
		})
		.superRefine((s, ctx) => {
			const reading = { hex: true, encoding: s["secret-encoding"] };
			const problem = secretProblem(s.secret, { atLeast: hs256SecretFloor }, reading);
			if (problem) ctx.addIssue({ code: "custom", message: problem, path: ["secret"] });
		}),
]);

const previousKey = {
	kid: kid.describe("The key id of a past signing key, unique in all rings."),
	"public-key": z
		.string()
		.min(1)
		.describe("The past key's public half, as PEM; a private PEM is taken too."),
	"expires-at": z.iso
		.datetime({ offset: true })
		.describe("When tokens signed by the past key stop being accepted."),
};
const previous = z.strictObject({
	...previousKey,
	alg: asymmetric.describe("The algorithm the past key signed with."),
});

const nextKey = {
	kid: kid.describe("The key id of the key that signs next, unique in all rings."),
	"public-key": z
		.string()
		.min(1)
		.describe("The next key's public half, as PEM; a private PEM is taken too."),
};
const next = z.strictObject({
	kid: nextKey.kid,
	alg: asymmetric.describe("The algorithm the next key will sign with."),
	"public-key": nextKey["public-key"],
});

const nextTold =
	"The key that signs next: published and verifying now, never signing, so verifiers know it before it signs.";
const previousTold = "Past signing keys that still verify tokens until each one's `expires-at`.";
const furtherRing = z.strictObject({
	alg: asymmetric.describe(
		"The algorithm of every key of the ring. No other ring's current key signs with it.",
	),
	signing: z
		.strictObject({
			kid: signingKid,
			"private-key": privatePem.describe("The ring's signing key, as a PKCS8 PEM."),
		})
		.describe("The key that signs now where the ring's algorithm is named."),
	next: z.strictObject(nextKey).optional().describe(nextTold),
	previous: z.array(z.strictObject(previousKey)).prefault([]).describe(previousTold),
});
const ringName = z
	.string()
	.regex(/^[a-z0-9][a-z0-9-]{0,31}$/, "a ring's name is 1 to 32 of a-z, 0-9 and -");

/** The rings' keys, the section's own part: the default ring, and those beside it. */
const ringKeys = {
	signing: signing.describe("The key the provider signs with now."),
	next: next.optional().describe(nextTold),
	previous: z.array(previous).prefault([]).describe(previousTold),
	rings: z
		.record(ringName, furtherRing)
		.prefault({})
		.describe(
			"Further key rings, by a name of your own (a-z, 0-9 and -, at most 32), each of one algorithm, for a module whose setting names that algorithm: `alg`, never HS256, `signing` (`kid`, `private-key`), `next` (`kid`, `public-key`) and `previous` (each `kid`, `public-key`, `expires-at`). The `signing`, `next` and `previous` beside it are the default ring, used wherever none is named.",
		),
};

const ring = z.strictObject(ringKeys);
/** The rings' keys as read. */
export type Section = z.output<typeof ring>;
/** One ring's keys, each with its algorithm beside it. */
export type RingSection = Omit<Section, "rings">;

const kidsUnique = (s: Section) =>
	new Set([s.signing.kid, ...s.previous.map((p) => p.kid)]).size === 1 + s.previous.length;
const nextUnique = (s: Section) =>
	s.next === undefined || ![s.signing.kid, ...s.previous.map((p) => p.kid)].includes(s.next.kid);

interface Named {
	readonly kid: string;
}
const kidsOf = (r: {
	readonly signing: Named;
	readonly next?: Named | undefined;
	readonly previous: readonly Named[];
}) => [r.signing, ...(r.next ? [r.next] : []), ...r.previous].map(({ kid }) => kid);

/** What a further ring shares with one before it, that an algorithm and a `kid` each name one key. */
function sharedByRings(s: Section) {
	const kids = new Set(kidsOf(s));
	const algorithms = new Set<string>([s.signing.alg]);
	const found: { readonly message: string; readonly path: string[] }[] = [];
	for (const [name, r] of Object.entries(s.rings)) {
		if (algorithms.has(r.alg)) {
			found.push({ message: "another ring's key signs with it", path: ["rings", name, "alg"] });
		}
		algorithms.add(r.alg);
		const own = kidsOf(r);
		if (new Set(own).size < own.length || own.some((id) => kids.has(id))) {
			found.push({ message: "duplicate kid", path: ["rings", name] });
		}
		for (const id of own) kids.add(id);
	}
	return found;
}

/** The operator section: the rings' keys, each `kid` unique, with the parts `more` gives beside them. */
export const sectionWith = <M extends z.ZodRawShape>(more: M) =>
	z
		.strictObject({ ...ringKeys, ...more })
		// The output holds the ring's keys whatever `more` adds; zod cannot tell so over a shape not yet known.
		.refine((s) => kidsUnique(s as Section), { message: "duplicate kid", path: ["previous"] })
		.refine((s) => nextUnique(s as Section), { message: "duplicate kid", path: ["next"] })
		.superRefine((s, ctx) => {
			for (const issue of sharedByRings(s as Section)) ctx.addIssue({ code: "custom", ...issue });
		});
