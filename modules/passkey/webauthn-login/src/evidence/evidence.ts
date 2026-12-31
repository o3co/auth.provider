import type { GrantInput } from "@mod/grants";
import type { BuildContext } from "@mod/kernel";
import { type Asserted, type PasskeyEvidence, passkeyAmr, passkeyEvidence } from "../contract.ts";

/** The members of the body the grant reads itself. */
const own: readonly string[] = ["assertion", "scope"];

/** What a request's evidence comes to: the amr it adds, none where there is nothing more, or its refusal. */
export type Judged =
	| { readonly kind: "holds"; readonly added: readonly string[] }
	| { readonly kind: "refused"; readonly reason: string };

export type Judge = (
	request: Pick<GrantInput, "value" | "client" | "binding">,
	asserted: Asserted,
) => Promise<Judged>;

/** What `evidenceIn` takes from the build context. */
export const evidenceTakes = [passkeyEvidence] as const;

/** The judge over the evidence modules contribute; refuses boot on evidence that cannot be one. */
export const evidenceIn = async (c: BuildContext<unknown>): Promise<Judge> => {
	const all = await c.collect(passkeyEvidence);
	const refusals = [
		...told("evidence of a member the grant itself reads", all, (e) => own.includes(e.member)),
		...told(
			"evidence whose declared amr is empty or holds pop",
			all,
			(e) => e.adds.length === 0 || passkeyAmr.some((amr) => e.adds.includes(amr)),
		),
	];
	return refusals.length > 0 ? c.refuseAll(refusals) : judgeOf(all);
};

function told(
	what: string,
	all: readonly PasskeyEvidence[],
	wrong: (evidence: PasskeyEvidence) => boolean,
) {
	const members = all.filter(wrong).map((evidence) => evidence.member);
	return members.length > 0
		? [{ where: "webauthn-login", reason: `${what}: ${members.join(", ")}` }]
		: [];
}

function judgeOf(all: readonly PasskeyEvidence[]): Judge {
	return async ({ value, client, binding }, { subject, challenge, userVerified, registrar }) => {
		const asserted = { subject, challenge, userVerified, ...(registrar ? { registrar } : {}) };
		const added = new Set<string>();
		for (const evidence of all) {
			const { member, adds } = evidence;
			const sent = value(member);
			if (sent === undefined) continue;
			const verdict = await evidence.judge(sent, asserted, {
				client,
				...(binding ? { binding } : {}),
			});
			if (verdict.kind === "refused") return verdict;
			if (verdict.kind === "none") continue;
			for (const amr of verdict.amr) {
				if (!adds.includes(amr)) {
					throw new TypeError(
						`webauthn-login: evidence of ${member} adds an amr it does not declare`,
					);
				}
				added.add(amr);
			}
		}
		return { kind: "holds", added: [...added] };
	};
}
