import { describe, expect, it } from "vitest";
import { checkingWith, compactLimit } from "../verification.ts";

const nowMs = 1_800_000_000_000;
const iat = nowMs / 1000;
const iss = "https://issuer.example";
const issued = { iss, sub: "s", aud: "api", client_id: "c", iat, exp: iat + 60, jti: "id" };

/** The check over a signature that holds for these claims, or for none. */
const checkOf = (claims: Readonly<Record<string, unknown>> | undefined, asked: string[] = []) =>
	checkingWith({
		signing: {
			verify: async (token) => {
				asked.push(token);
				return claims ? { kind: "valid", claims } : { kind: "invalid", reason: "signature" };
			},
		},
		bindings: { tokenTypeOf: (member) => (member === "jkt" ? "DPoP" : undefined) },
		iss,
		now: () => nowMs,
		readBack: (given) => {
			const added = given as Readonly<Record<string, unknown>> | undefined;
			if (added && "outside" in added) throw new TypeError("outside the rules");
			return added && Object.keys(added).length > 0 ? (added as never) : undefined;
		},
	});
const reasonOf = async (claims: Record<string, unknown>) => {
	const checked = await checkOf({ ...issued, ...claims })("t");
	return checked.kind === "invalid" ? checked.reason : checked.kind;
};
const chain = (depth: number): object => ({
	sub: "a",
	...(depth > 1 ? { act: chain(depth - 1) } : {}),
});

describe("reading an access token back", () => {
	it("answers the grant frozen, the times, the token type and the binding", async () => {
		const checked = await checkOf({
			...issued,
			scope: "a b",
			act: chain(2),
			amr: ["pwd"],
			auth_time: iat - 5,
			acr: "1",
			o3co_standing_at: iat - 9,
			cnf: { jkt: "x" },
			team: "t",
		})("t");
		expect(checked).toEqual({
			kind: "checked",
			issuedAt: nowMs,
			access: {
				kind: "valid",
				id: "id",
				expiresAt: nowMs + 60_000,
				standingAt: nowMs - 9_000,
				tokenType: "DPoP",
				binding: { member: "jkt", confirmation: "x", tokenType: "DPoP" },
				grant: {
					subject: "s",
					issuedTo: "c",
					audience: ["api"],
					scope: ["a", "b"],
					actor: { subject: "a", actor: { subject: "a" } },
					amr: ["pwd"],
					authenticatedAt: nowMs - 5_000,
					acr: "1",
					claims: { team: "t" },
				},
			},
		});
		if (checked.kind !== "checked") return;
		const { grant } = checked.access;
		for (const part of [grant, grant.audience, grant.scope, grant.amr, grant.actor]) {
			expect(Object.isFrozen(part)).toBe(true);
		}
		expect(Object.isFrozen(grant.actor?.actor)).toBe(true);
	});

	it("refuses a token over the limit before its signature is asked", async () => {
		const asked: string[] = [];
		const check = checkOf(issued, asked);
		expect(await check("t".repeat(compactLimit + 1))).toEqual({ kind: "invalid", reason: "shape" });
		expect(asked).toEqual([]);
		expect((await check("t".repeat(compactLimit))).kind).toBe("checked");
	});

	it("tells a signature that does not hold, another issuer and an end come, before the times and the binding", async () => {
		expect(await checkOf(undefined)("t")).toEqual({ kind: "invalid", reason: "signature" });
		const twoBindings = { cnf: { jkt: "x", "x5t#S256": "y" } };
		expect(await reasonOf({ iss: "https://other.example", exp: iat - 1, ...twoBindings })).toBe(
			"issuer",
		);
		expect(await reasonOf({ exp: iat, ...twoBindings })).toBe("expired");
		expect(await reasonOf(twoBindings)).toBe("shape");
	});

	it("takes a token ended within the allowance alone", async () => {
		const check = checkOf({ ...issued, iat: iat - 60, exp: iat - 10 });
		expect((await check("t", 10_001)).kind).toBe("checked");
		expect(await check("t", 10_000)).toEqual({ kind: "invalid", reason: "expired" });
	});

	it("refuses as shape what tokens never issues, up to its bounds", async () => {
		const taken: Record<string, unknown>[] = [
			{ iat: iat + 60, exp: iat + 120 },
			{ exp: iat + 86_400 },
			{ act: chain(16) },
			{ o3co_standing_at: iat },
		];
		for (const claims of taken) expect(await reasonOf(claims)).toBe("checked");
		const refused: Record<string, unknown>[] = [
			{ iat: iat + 61, exp: iat + 120 },
			{ iat: iat + 30, exp: iat + 20 },
			{ exp: iat + 86_401 },
			{ act: chain(17) },
			{ act: { sub: 1 } },
			{ o3co_standing_at: iat + 1 },
			{ o3co_standing_at: "0" },
			{ cnf: { other: "x" } },
			{ jti: "" },
			{ aud: 1 },
			{ outside: 1 },
		];
		for (const claims of refused) {
			expect(await reasonOf(claims), JSON.stringify(claims).slice(0, 60)).toBe("shape");
		}
	});
});
