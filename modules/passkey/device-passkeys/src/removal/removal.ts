import { type Audit, audit, declaredAudit } from "@mod/audit";
import { jsonAnswer, type Route } from "@mod/http";
import type { BuildContext } from "@mod/kernel";
import { type Registrations, registrations } from "@mod/passkeys";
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
import type { Settings } from "../section.ts";

export interface RemovalParts {
	readonly exchange: Exchange;
	readonly prove: ProveDevice;
	readonly assertions: Assertions;
	readonly registrations: Pick<Registrations, "removed">;
	readonly revocation: Pick<SubjectRevocation, "check">;
	readonly audit: Pick<Audit, "record">;
}

/** The route that ends the passkey its user asserts on a device. */
export function removalRoute(p: RemovalParts): Route {
	const { route, holdsSecondFactor } = p.exchange;
	const { record } = declaredAudit(p.audit, events);
	const refused = p.exchange.refusing("device_passkey.removal.refused");
	return route("removal", async (request, body) => {
		const { device_proof: proof, assertion } = body;
		if (typeof proof !== "string") return invalid("device_proof must be a string");
		if (!isObject(assertion)) return invalid("assertion must be an object");
		const challenge = challengeOf(assertion);
		if (challenge === undefined) return invalid(unreadable);
		const proved = await p.prove(proof, { purpose: "removal", challenge });
		if (proved.kind === "refused") return refused(request, unproved(proved.reason));
		const { subject, device } = proved;
		if (await holdsSecondFactor(subject)) return refused(request, secondFactorHeld, subject);
		const asserted = await p.assertions.judged(assertion, proved);
		if (asserted.refused !== undefined) {
			return refused(request, unproved(asserted.refused), subject);
		}
		if ((await p.revocation.check(subject, asserted.since)) !== "valid") {
			return refused(request, unproved("revoked"), subject);
		}
		const named = { entry: device.entry, device: device.digest, ...sourced(request) };
		const ended = await p.registrations.removed(subject, asserted.credentialId).catch((error) => {
			record("device_passkey.removal.unsure", { subject, attributes: named });
			throw error;
		});
		if (!ended.removed) return refused(request, unproved("passkey_refused"), subject);
		record("device_passkey.removed", { subject, attributes: named });
		return jsonAnswer(200, {});
	});
}

/** What `removalIn` takes from the build context, beside what its callers give it. */
export const removalTakes = [audit, registrations, subjectRevocation] as const;

/** The route over the assembly's contracts. */
export const removalIn = async (
	c: BuildContext<Settings>,
	prove: ProveDevice,
	exchange: Exchange,
	assertions: Assertions,
) =>
	removalRoute({
		exchange,
		prove,
		assertions,
		registrations: await c.get(registrations),
		revocation: await c.get(subjectRevocation),
		audit: await c.get(audit),
	});
