import type { HintReader } from "@mod/authorize";
import type { Keys } from "@mod/keys";
import type { Hint, IdTokenHints } from "../contract.ts";

const nonEmpty = (value: unknown): value is string => typeof value === "string" && value.length > 0;

/** The client the token was issued to: `azp` when the audience names it, else the one audience. */
const clientOf = (aud: unknown, azp: unknown): string | undefined => {
	const audience = typeof aud === "string" ? [aud] : Array.isArray(aud) ? aud : [];
	if (nonEmpty(azp) && audience.includes(azp)) return azp;
	const [only] = audience;
	return audience.length === 1 && nonEmpty(only) ? only : undefined;
};

/**
 * The longest hint read, in characters, checked before it is parsed or verified: the routes that take
 * one let none longer through (a GET's 16 KiB of request line and headers, rp-logout's 64 KiB form),
 * so the reader holds its own bound rather than its callers'.
 */
const longestHint = 65_536;

export function hintsOver(p: {
	readonly keys: Keys;
	readonly issuer: string;
	/** The operator's list, where there is one; else the default ring's keys take a hint. */
	readonly algorithms?: readonly string[];
}): IdTokenHints {
	return {
		check: async (token): Promise<Hint> => {
			if (token.length > longestHint) return { kind: "invalid" };
			const verified = await p.keys.verify(token, "JWT", { algorithms: p.algorithms });
			if (verified.kind !== "valid") return { kind: "invalid" };
			const { iss, sub, iat, exp, sid, aud, azp } = verified.claims;
			if (iss !== p.issuer || !nonEmpty(sub)) return { kind: "invalid" };
			if (typeof iat !== "number" || typeof exp !== "number") return { kind: "invalid" };
			if (!nonEmpty(sid)) return { kind: "sessionless" };
			const client = clientOf(aud, azp);
			const issuedAt = iat * 1000;
			return { kind: "valid", subject: sub, session: sid, issuedAt, ...(client ? { client } : {}) };
		},
	};
}

/**
 * authorize's reading of a hint, in its words: the subject of an ID token `check` takes, an expired
 * one included; any other, one naming no session among them, invalid.
 */
export const hintReaderOf = (hints: IdTokenHints): HintReader => ({
	read: async (hint) => {
		const checked = await hints.check(hint);
		return checked.kind === "valid"
			? { kind: "subject", subject: checked.subject }
			: { kind: "invalid" };
	},
});
