import { type Audit, audit, declaredAudit } from "@mod/audit";
import { type HttpRequest, type HttpResponse, jsonAnswer, type Route, use } from "@mod/http";
import type { BuildContext } from "@mod/kernel";
import { requestsPerSource, type Window } from "@mod/rate-limit";
import { determinedSource } from "@mod/request-source";
import events from "../audit-events.ts";
import type { SecondFactorHolding } from "../contract.ts";
import type { Settings } from "../section.ts";

export type Json = Readonly<Record<string, unknown>>;

/** A refusal as answered, with why it is recorded. */
export interface Refusal {
	readonly status: 401 | 403 | 409;
	readonly error: string;
	readonly reason: string;
}

/** One answer for whatever a device or its user failed to show, so it never tells which. */
export const unproved = (reason: string): Refusal => ({
	status: 401,
	error: "invalid_device_proof",
	reason,
});
export const secondFactorHeld: Refusal = {
	status: 403,
	error: "not_allowed",
	reason: "second_factor_held",
};

export const invalid = (description: string): HttpResponse =>
	jsonAnswer(400, { error: "invalid_request", error_description: description });

export const unreadable = "unreadable client data";

export const isObject = (value: unknown): value is Json =>
	typeof value === "object" && value !== null && !Array.isArray(value);

/** What an audit event records of the request: its source, when determined. */
export const sourced = (request: HttpRequest) => {
	const source = determinedSource(request);
	return source === undefined ? {} : { source };
};

export interface ExchangeParts {
	/** Whether the subject holds a second factor; none where the app keeps none. */
	readonly secondFactor: SecondFactorHolding["held"] | undefined;
	readonly audit: Pick<Audit, "record">;
	readonly window: Window;
}

/** How the package's routes meet a request and refuse it. */
export function exchangeOver(p: ExchangeParts) {
	const { record } = declaredAudit(p.audit, events);
	return {
		route: (
			path: string,
			handle: (request: HttpRequest, body: Json) => Promise<HttpResponse>,
		): Route => ({
			method: "POST",
			path: `/oauth/device-passkeys/${path}`,
			uses: [use(requestsPerSource, { name: "device-passkeys", window: p.window })],
			takes: ["json"],
			crossSite:
				"It reads no cookie: each request holds a proof the device's own key signs for it, which another site has none of.",
			handle: (request) => handle(request, request.json ?? {}),
		}),
		/** Records a refusal as `kind`, of the subject where the proof told one, and answers it. */
		refusing:
			(kind: "device_passkey.registration.refused" | "device_passkey.removal.refused") =>
			(request: HttpRequest, { status, error, reason }: Refusal, subject?: string) => {
				record(kind, {
					...(subject === undefined ? {} : { subject }),
					attributes: { reason, ...sourced(request) },
				});
				return jsonAnswer(status, { error });
			},
		holdsSecondFactor: async (subject: string) =>
			p.secondFactor !== undefined && (await p.secondFactor(subject)),
	};
}

export type Exchange = ReturnType<typeof exchangeOver>;

/** What `exchangeIn` takes from the build context, beside the reading of second factors. */
export const exchangeTakes = [audit] as const;

/** The exchange over the assembly's contracts. */
export const exchangeIn = async (
	c: BuildContext<Settings>,
	secondFactor: ExchangeParts["secondFactor"],
) =>
	exchangeOver({
		secondFactor,
		audit: await c.get(audit),
		window: { limit: c.section.requests, ms: c.section.window * 1000 },
	});
