import { type Audit, audit, declaredAudit } from "@mod/audit";
import { type HttpRequest, type HttpResponse, jsonAnswer, type Route, use } from "@mod/http";
import type { BuildContext } from "@mod/kernel";
import { isLabel } from "@mod/labels";
import {
	type PasskeyHolding,
	type Passkeys,
	passkeyHolding,
	passkeys,
	type Registrations,
	registrations,
} from "@mod/passkeys";
import { requestsPerSource, type Window } from "@mod/rate-limit";
import { determinedSource } from "@mod/request-source";
import { type SubjectRevocation, subjectRevocation } from "@mod/subject-revocation";
import { challengeOf } from "@mod/webauthn";
import events from "../audit-events.ts";
import type { SecondFactorHolding } from "../contract.ts";
import type { DeviceProof, ProveDevice } from "../proof/proof.ts";
import { registrarOf, requesterOf } from "../registrar.ts";
import type { Settings } from "../section.ts";

export interface RegistrationParts {
	readonly prove: ProveDevice;
	readonly passkeys: Passkeys;
	readonly registrations: Pick<Registrations, "creation" | "register">;
	readonly holding: Pick<PasskeyHolding, "held">;
	/** Whether the subject holds a second factor; none where the app keeps none. */
	readonly secondFactor: SecondFactorHolding["held"] | undefined;
	readonly revocation: Pick<SubjectRevocation, "check">;
	readonly audit: Pick<Audit, "record">;
	readonly window: Window;
}

type Proved = Extract<DeviceProof, { kind: "proved" }>;
type Json = Readonly<Record<string, unknown>>;

/** A refusal as answered, with why it is recorded. */
interface Refusal {
	readonly status: 401 | 403 | 409;
	readonly error: string;
	readonly reason: string;
}

/** One answer for whatever a device or its user failed to show, so it never tells which. */
const unproved = (reason: string): Refusal => ({
	status: 401,
	error: "invalid_device_proof",
	reason,
});
const secondFactorHeld: Refusal = {
	status: 403,
	error: "not_allowed",
	reason: "second_factor_held",
};

const invalid = (description: string): HttpResponse =>
	jsonAnswer(400, { error: "invalid_request", error_description: description });

const unreadable = "unreadable client data";

const isObject = (value: unknown): value is Json =>
	typeof value === "object" && value !== null && !Array.isArray(value);

/** The routes that register a passkey from a device-ID sign-in: options, then keeping what a response creates. */
export function registrationRoutes(p: RegistrationParts): {
	readonly options: Route;
	readonly verify: Route;
} {
	const { record } = declaredAudit(p.audit, events);
	const sourced = (request: HttpRequest) => {
		const source = determinedSource(request);
		return source === undefined ? {} : { source };
	};
	/** Records the refusal, of the subject where the proof told one, and answers it. */
	const refused = (
		request: HttpRequest,
		{ status, error, reason }: Refusal,
		subject?: string,
	): HttpResponse => {
		record("device_passkey.registration.refused", {
			...(subject === undefined ? {} : { subject }),
			attributes: { reason, ...sourced(request) },
		});
		return jsonAnswer(status, { error });
	};
	const holdsSecondFactor = async (subject: string) =>
		p.secondFactor !== undefined && (await p.secondFactor(subject));

	/** Since when the passkey asserted beside a proof lets its subject go on, or why it does not. */
	const assertedBy = async (assertion: Json, { subject, device }: Proved) => {
		const asserted = await p.passkeys.assert(assertion, requesterOf(device));
		if (asserted.kind === "refused") return { refused: "passkey_refused" };
		if (asserted.subject !== subject) return { refused: "another_subject" };
		if (!asserted.userVerified) return { refused: "user_not_verified" };
		return { since: asserted.challengedAt };
	};

	const route = (
		path: string,
		handle: (request: HttpRequest, body: Json) => Promise<HttpResponse>,
	) =>
		({
			method: "POST",
			path: `/oauth/device-passkeys/registration/${path}`,
			uses: [use(requestsPerSource, { name: "device-passkeys", window: p.window })],
			takes: ["json"],
			crossSite:
				"It reads no cookie: each request holds a proof the device's own key signs for it, which another site has none of.",
			handle: (request: HttpRequest) => handle(request, request.json ?? {}),
		}) satisfies Route;

	const options = route("options", async (request, body) => {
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
			const asserted = await assertedBy(assertion, proved);
			if (asserted.refused !== undefined) {
				return refused(request, unproved(asserted.refused), subject);
			}
			since = asserted.since;
		} else if (await p.holding.held(subject)) {
			const asked = await p.passkeys.challenge(requesterOf(device), {
				userVerification: "required",
			});
			return jsonAnswer(200, { kind: "assertion", options: asked.options });
		}
		const made = await p.registrations.creation(subject, registrarOf(device));
		// Read once the new challenge is stamped: a revocation this does not see is later, and verify refuses by it.
		if (since !== undefined && (await p.revocation.check(subject, since)) !== "valid") {
			return refused(request, unproved("revoked"), subject);
		}
		return jsonAnswer(200, { kind: "creation", options: made.options });
	});

	const verify = route("verify", async (request, body) => {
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

/** What `registrationIn` takes from the build context, beside the device's proof. */
export const registrationTakes = [
	audit,
	passkeys,
	registrations,
	passkeyHolding,
	subjectRevocation,
] as const;

/** The routes over the assembly's contracts. */
export const registrationIn = async (
	c: BuildContext<Settings>,
	prove: ProveDevice,
	secondFactor: SecondFactorHolding["held"] | undefined,
) =>
	registrationRoutes({
		prove,
		passkeys: await c.get(passkeys),
		registrations: await c.get(registrations),
		holding: await c.get(passkeyHolding),
		secondFactor,
		revocation: await c.get(subjectRevocation),
		audit: await c.get(audit),
		window: { limit: c.section.requests, ms: c.section.window * 1000 },
	});
