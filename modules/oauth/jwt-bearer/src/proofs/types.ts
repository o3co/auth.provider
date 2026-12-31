import { typOf } from "@mod/external-jwt";
import type { BuildContext } from "@mod/kernel";
import { decodeProtectedHeader } from "jose";
import { signerProofTypes } from "../contract.ts";
import { idJagTyp } from "../id-jag/id-jag.ts";

/** The types a proof cannot have: a plain JWT's, an access token's (RFC 9068), an ID-JAG's, none. */
const others: readonly (string | undefined)[] = ["jwt", "at+jwt", idJagTyp, ""];

/** Whether an assertion's header, read unverified, has a type a module declares for its proofs. */
export type NamesProof = (assertion: string) => boolean;

/** The types modules declare for their proofs, asked by a type as written. */
export interface DeclaredTypes {
	has(typ: string): boolean;
}

/** What `proofTypesIn` and `declaredTypesIn` take from the build context. */
export const proofTypesTakes = [signerProofTypes] as const;

export async function declaredTypesIn(c: BuildContext<unknown>): Promise<DeclaredTypes> {
	const types = new Set((await c.collect(signerProofTypes)).map(({ typ }) => typOf({ typ })));
	return { has: (typ) => types.has(typOf({ typ })) };
}

/** What tells a proof from an assertion, or why boot is refused. */
export async function proofTypesIn(c: BuildContext<unknown>): Promise<
	| { readonly kind: "types"; readonly names: NamesProof }
	| {
			readonly kind: "refused";
			readonly refusals: readonly { readonly where: string; readonly reason: string }[];
	  }
> {
	const declared = await c.collect(signerProofTypes);
	const wrong = declared.filter(({ typ }) => others.includes(typOf({ typ })));
	if (wrong.length > 0) {
		const refusals = wrong.map(({ typ }) => ({
			where: "jwt-bearer",
			reason: `a proof's type that is empty or another JWT's: ${JSON.stringify(typ)}`,
		}));
		return { kind: "refused", refusals };
	}
	const types = await declaredTypesIn(c);
	const names = (assertion: string) => {
		try {
			const { typ } = decodeProtectedHeader(assertion);
			return typeof typ === "string" && types.has(typ);
		} catch {
			// No JWT has no type: refused on its way as any such.
			return false;
		}
	};
	return { kind: "types", names };
}
