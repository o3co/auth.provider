import { defineModule } from "@mod/kernel";
import { enforcers } from "@mod/mfa";
import {
	type FirstBindingGate,
	factorKinds,
	firstBindingGates,
	secondFactorAmr,
} from "@mod/mfa-extensions";
import { type FactorReading, factorReading } from "@mod/mfa-reading";
import { type AuthContext, type Sessions, sessions } from "@mod/session";
import { entryRequirements } from "@mod/session-requirements";
import { type Admission, secondFactors } from "./contract.ts";

const admit = { kind: "admit" } as const;
const short = (error: string) => ({ kind: "short", answer: { error } }) as const;

/** When the sign-in was, where it is known: a time the upstream did not give is never recent. */
const signedInAt = (context: AuthContext) =>
	context.authenticatedAtUnknown ? undefined : context.authenticatedAt;
/** When a second factor was last proven: a raise that added one, else a login that did; any other raise says nothing of one. */
const secondFactorAt = (context: AuthContext) => {
	const raised = context.raisedAmr?.includes(secondFactorAmr) ? context.raisedAt : undefined;
	if (raised !== undefined) return raised;
	return context.amr.includes(secondFactorAmr) ? signedInAt(context) : undefined;
};
const provenWithin = (context: AuthContext, open: () => Sessions) => {
	const at = secondFactorAt(context);
	return at !== undefined && open().recent(at);
};

/** How the binding rule admits: by a second factor proved recently, by a recent sign-in while none is held, or not. */
type Binding = "proven" | "signed-in" | "short";

/**
 * The rule a session binds a factor by, and changes credentials by, read once: a second factor proved
 * recently, or a recent sign-in while no counting factor is held. Asked first, every time: a subject the
 * witness marks while holding none stops here.
 */
const bindingRule =
	(decided: FactorReading, open: () => Sessions) =>
	async (context: AuthContext): Promise<Binding> => {
		const holds = await decided.countingHeld(context.subject, "credentials");
		if (provenWithin(context, open)) return "proven";
		// With no counting factor yet, a recent sign-in is the strongest proof there is.
		const signedIn = signedInAt(context);
		if (signedIn === undefined || !open().recent(signedIn)) return "short";
		return holds ? "short" : "signed-in";
	};
const stepUp = short("step_up_required");
/** Whether a gate may ask a proof: only `false` says it never asks, so one answering anything else, whatever its type says, may. */
const mayAskAny = (gates: readonly FirstBindingGate[]) => gates.some((g) => g.mayAsk?.() !== false);

export default defineModule(
	{
		name: "mfa-entry",
		replicaSafe: true,
		takes: [factorKinds, factorReading, firstBindingGates, sessions],
	},
	(m) => [
		m.contribute(enforcers).by(() => ({ name: "mfa-entry" })),
		m.provide(secondFactors).by(async (c) => {
			const open = c.late(sessions);
			const rule = bindingRule(await c.get(factorReading), open);
			return {
				provenRecently: (context) => provenWithin(context, open),
				mayBind: async (context) => {
					const judged = await rule(context);
					return judged === "short" ? stepUp : admit;
				},
			};
		}),
		m.contribute(entryRequirements).by(async (c) => {
			const decided = await c.get(factorReading);
			const required = decided.secondFactorRequired();
			const kinds = await c.collect(factorKinds);
			const lifting = kinds.some((k) => k.counts && k.addsSecondFactor);
			if (required && !lifting) {
				return c.refuse("mfa.mode", "required needs a kind that counts to add mfa");
			}
			const rule = bindingRule(decided, c.late(sessions));
			const gates = await c.collect(firstBindingGates);
			// Reached under optional alone, required being refused above. Nothing lifts the hold here until a proof
			// given in the session admits credentials; warned, not refused, as refusing would stop deployments that run
			// and push them to asking no proof.
			if (!lifting && mayAskAny(gates)) {
				c.log.warn("mfa-entry.no_first_binding", {
					reason:
						"a subject signing in without mfa and holding no counting factor can register no passkey and link no IdP: no composed kind both counts and adds mfa",
				});
			}
			/**
			 * The binding rule, except a recent sign-in alone, with no counting factor held, falls short where a
			 * gate may ask a proof: a first binding then goes through the session's own enrolment, behind it.
			 */
			const credentials = async (context: AuthContext): Promise<Admission> => {
				const judged = await rule(context);
				if (judged === "short") return stepUp;
				if (judged === "proven" || !mayAskAny(gates)) return admit;
				return short("mfa_enrollment_required");
			};
			return {
				// mfa's name: answers and records outside name the requirement by it.
				name: "mfa",
				judges: ["use", "credentials"],
				admits: async (context, level) => {
					if (level === "use" && required && !context.amr.includes(secondFactorAmr)) {
						return short("mfa_required");
					}
					return level === "credentials" ? credentials(context) : admit;
				},
			};
		}),
	],
);
