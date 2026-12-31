import {
	algorithms,
	type SignerAlgorithm,
	type SignerKeys,
	takenAlgorithms,
} from "@mod/jwt-bearer";
import { deepFreeze, type Log, Unavailable } from "@mod/kernel";
import { jsonObjectOf, type Narrower, type Outbound, postJson } from "@mod/outbound";
import { publicMembers } from "@mod/public-keys";
import { z } from "zod";

export interface LookupParts {
	readonly issuer: string;
	readonly url: string;
	readonly out: Outbound;
	readonly credential: string | undefined;
	readonly narrower: Narrower;
	readonly warn: Log["warn"];
}

const answerShape = z.object({
	keys: z.array(z.record(z.string(), z.unknown())),
	algorithms: z
		.array(z.enum(takenAlgorithms as [SignerAlgorithm, ...SignerAlgorithm[]]))
		.min(1)
		.optional(),
	storage: z.string().optional(),
});

/** The signer keys of one issuer, asked of the ledger on every assertion, never kept. */
export function keysAt(parts: LookupParts): SignerKeys {
	const { issuer, url, out, credential, narrower, warn } = parts;
	/** Logs why the ledger failed, by its kind or status alone, and answers unavailable. */
	const failed = (why: { reason: string } | { status: number }) => {
		warn("signer-keys-http.ledger_failed", why);
		return new Unavailable("signer-keys-http");
	};
	return {
		issuer,
		// The ledger answers a signer's own keys alone, as the Deployment section asks of it.
		perSigner: true,
		async keysOf({ subject, kid }) {
			// A kid the assertion does not name is left out, as JSON writes no undefined member.
			const body = { issuer, subject, kid };
			const answer = await postJson(out, { url, body, credential, narrower }, (reason) =>
				failed({ reason }),
			);
			// Not known, or known and revoked: both are no keys here.
			if (answer.status === 404 || answer.status === 410) return { kind: "none" };
			if (answer.status !== 200) throw failed({ status: answer.status });
			const read = jsonObjectOf(answer);
			const parsed = read.kind === "object" ? answerShape.safeParse(read.value) : undefined;
			// The ledger says the signer holds no key now.
			if (parsed?.success && parsed.data.keys.length === 0) return { kind: "none" };
			const keys = parsed?.success
				? // Only a key keys reads as public alone, its own members and those describing it, is handed on.
					parsed.data.keys.filter((jwk) => publicMembers(jwk) !== undefined)
				: [];
			if (!parsed?.success || keys.length === 0) throw failed({ reason: "malformed" });
			// Some keys left out of an answer that still names one: told by their count alone.
			const dropped = parsed.data.keys.length - keys.length;
			if (dropped > 0) warn("signer-keys-http.keys_dropped", { count: dropped });
			return deepFreeze({
				kind: "keys",
				keys,
				algorithms: parsed.data.algorithms ?? [...algorithms],
				// Any other word, or none, tells nothing of how they are kept.
				...(parsed.data.storage === "hardware" ? { hardware: true } : {}),
			});
		},
	};
}
