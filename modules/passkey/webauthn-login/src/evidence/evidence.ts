import type { GrantInput } from "@mod/grants";
import type { BuildContext } from "@mod/kernel";
import { type Asserted, type PasskeyEvidence, passkeyAmr, passkeyEvidence } from "../contract.ts";

/** The members of the body the grant reads itself, whatever `acr-values` says. */
const own: readonly string[] = ["assertion", "scope", "acr_values"];

/** What a request's evidence comes to: the amr it adds, none where there is nothing more, or a refusal. */
export type Judged =
	| { readonly kind: "holds"; readonly added: readonly string[] }
	| { readonly kind: "refused" };

export type Judge = (
	request: Pick<GrantInput, "value" | "client" | "binding">,
	asserted: Asserted,
) => Promise<Judged>;

/** What `evidenceIn` takes from the build context. */
export const evidenceTakes = [passkeyEvidence] as const;

/** Why evidence cannot be asked, or none. */
function refusalOf({ member, adds }: PasskeyEvidence): string | undefined {
	if (own.includes(member)) return `evidence of a member the grant itself reads: ${member}`;
	if (adds.length === 0 || passkeyAmr.some((amr) => adds.includes(amr))) {
		return `evidence whose declared amr is empty or holds pop: ${member}`;
	}
	return undefined;
}

/** The judge over the evidence modules contribute; refuses boot on evidence it cannot ask. */
export const evidenceIn = async (c: BuildContext<unknown>): Promise<Judge> => {
	const all = await c.collect(passkeyEvidence);
	const reasons = all.map(refusalOf).filter((reason) => reason !== undefined);
	if (reasons.length > 0) {
		return c.refuseAll(reasons.map((reason) => ({ where: "webauthn-login", reason })));
	}
	return judgeWith(all);
};

function judgeWith(all: readonly PasskeyEvidence[]): Judge {
	// What was declared as boot checked it, whatever becomes of the contributor's own list.
	const asked = all.map((evidence) => ({ evidence, adds: new Set(evidence.adds) }));
	return async ({ value, client, binding }, { subject, challenge, userVerified, registrar }) => {
		const asserted = { subject, challenge, userVerified, ...(registrar ? { registrar } : {}) };
		const request = { client, ...(binding ? { binding } : {}) };
		const added = new Set<string>();
		for (const { evidence, adds } of asked) {
			const { member } = evidence;
			const sent = value(member);
			if (sent === undefined) continue;
			const verdict = await evidence.judge(sent, asserted, request);
			if (verdict.kind === "refused") return { kind: "refused" };
			if (verdict.kind === "none") continue;
			if (verdict.kind !== "adds" || !verdict.amr.every((amr) => adds.has(amr))) {
				throw new TypeError(
					`webauthn-login: evidence of ${member} answers what it does not declare`,
				);
			}
			for (const amr of verdict.amr) added.add(amr);
		}
		return { kind: "holds", added: [...added] };
	};
}
