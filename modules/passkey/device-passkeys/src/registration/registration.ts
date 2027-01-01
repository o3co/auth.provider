import { type Audit, audit, declaredAudit } from "@mod/audit";
import { jsonAnswer, type Route } from "@mod/http";
import type { BuildContext } from "@mod/kernel";
import { isLabel } from "@mod/labels";
import {
	type PasskeyHolding,
	passkeyHolding,
	type Registrations,
	registrations,
} from "@mod/passkeys";
import { type SubjectRevocation, subjectRevocation } from "@mod/subject-revocation";
import { challengeOf } from "@mod/webauthn";
import type { Assertions } from "../assertion/assertion.ts";
import events from "../audit-events.ts";
import {
	type Exchange,
	invalid,
	isObject,
	secondFactorHeld,
	sourced,
	unproved,
	unreadable,
} from "../exchange/exchange.ts";
import type { ProveDevice } from "../proof/proof.ts";
import { registrarOf } from "../registrar.ts";
import type { Settings } from "../section.ts";

export interface RegistrationParts {
	readonly exchange: Exchange;
	readonly prove: ProveDevice;
	readonly assertions: Assertions;
	readonly registrations: Pick<Registrations, "creation" | "register">;
	readonly holding: Pick<PasskeyHolding, "held">;
	readonly revocation: Pick<SubjectRevocation, "check">;
	readonly audit: Pick<Audit, "record">;
}

/** The routes that register a passkey from a device-ID sign-in: options, then keeping what a response creates. */
export function registrationRoutes(p: RegistrationParts): {
	readonly options: Route;
	readonly verify: Route;
} {
	const { route, holdsSecondFactor } = p.exchange;
	const { record } = declaredAudit(p.audit, events);
	const refused = p.exchange.refusing("device_passkey.registration.refused");

	const options = route("registration/options", async (request, body) => {
		const { device_proof: proof, assertion } = body;
		if (typeof proof !== "string") return invalid("device_proof must be a string");
		if (assertion !== undefined && !isObject(assertion)) {
			return invalid("assertion must be an object");
		}
		const challenge = assertion && challengeOf(assertion);
		if (assertion && challenge === undefined) return invalid(unreadable);
		const proved = await p.prove(proof, {
			purpose: "registration-options",
			challenge,
		});
		if (proved.kind === "refused") return refused(request, unproved(proved.reason));
		const { subject, device } = proved;
		if (await holdsSecondFactor(subject)) return refused(request, secondFactorHeld, subject);
		let since: number | undefined;
		if (assertion) {
			const asserted = await p.assertions.judged(assertion, proved);
			if (asserted.refused !== undefined) {
				return refused(request, unproved(asserted.refused), subject);
			}
			since = asserted.since;
		} else if (await p.holding.held(subject)) {
			return jsonAnswer(200, { kind: "assertion", options: await p.assertions.askedOf(device) });
		}
		const made = await p.registrations.creation(subject, registrarOf(device));
		// Read once the new challenge is stamped: a revocation this does not see is later, and verify refuses by it.
		if (since !== undefined && (await p.revocation.check(subject, since)) !== "valid") {
			return refused(request, unproved("revoked"), subject);
		}
		return jsonAnswer(200, { kind: "creation", options: made.options });
	});

	const verify = route("registration/verify", async (request, body) => {
		const { device_proof: proof, response, nickname } = body;
		if (typeof proof !== "string") return invalid("device_proof must be a string");
		if (!isObject(response)) return invalid("response must be an object");
		if (nickname !== undefined && (typeof nickname !== "string" || !isLabel(nickname))) {
			return invalid("invalid nickname");
		}
		const challenge = challengeOf(response);
		if (challenge === undefined) return invalid(unreadable);
		const proved = await p.prove(proof, { purpose: "registration", challenge });
		if (proved.kind === "refused") return refused(request, unproved(proved.reason));
		const { subject, device } = proved;
		const registrar = registrarOf(device);
		const named = { entry: device.entry, device: device.digest, ...sourced(request) };
		const first = !(await p.holding.held(subject));
		// Asked before the write and again after it: a factor or a revocation seen by either leaves nothing usable.
		let factorHeld = false;
		let admissions = 0;
		const admitted = async (challengedAt: number) => {
			factorHeld = await holdsSecondFactor(subject);
			if (factorHeld || (await p.revocation.check(subject, challengedAt)) !== "valid") return false;
			admissions += 1;
			return true;
		};
		const kept = await p.registrations
			.register(subject, response, nickname, admitted, registrar)
			.catch((error) => {
				// Admitted both times, the passkey may be usable, though something after failed.
				if (admissions === 2) {
					record("device_passkey.registration.unsure", { subject, attributes: named });
				}
				throw error;
			});
		if (kept.kind === "refused") {
			const { reason } = kept;
			if (reason === "unreadable") return invalid(unreadable);
			if (factorHeld) return refused(request, secondFactorHeld, subject);
			if (reason === "conflict" || reason === "full") {
				return refused(request, { status: 409, error: reason, reason }, subject);
			}
			const why = reason === "revoked" ? reason : "passkey_refused";
			return refused(request, unproved(why), subject);
		}
		record("device_passkey.registered", {
			subject,
			attributes: { ...named, first: String(first) },
		});
		const { id, transports, backedUp } = kept.credential;
		return jsonAnswer(200, { credentialId: id, ...(transports ? { transports } : {}), backedUp });
	});

	return { options, verify };
}

/** What `registrationIn` takes from the build context, beside what its callers give it. */
export const registrationTakes = [audit, registrations, passkeyHolding, subjectRevocation] as const;

/** The routes over the assembly's contracts. */
export const registrationIn = async (
	c: BuildContext<Settings>,
	prove: ProveDevice,
	exchange: Exchange,
	assertions: Assertions,
) =>
	registrationRoutes({
		exchange,
		prove,
		assertions,
		registrations: await c.get(registrations),
		holding: await c.get(passkeyHolding),
		revocation: await c.get(subjectRevocation),
		audit: await c.get(audit),
	});
