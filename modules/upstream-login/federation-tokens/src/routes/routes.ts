import { type Audit, audit, declaredAudit } from "@mod/audit";
import { type Client, type Clients, clients, type Section } from "@mod/clients";
import {
	type HttpRequest,
	type HttpResponse,
	jsonAnswer,
	noStore,
	type Route,
	use,
} from "@mod/http";
import { type BuildContext, isUnavailable, type Log } from "@mod/kernel";
import { requestsPerSource } from "@mod/rate-limit";
import { registrable } from "@mod/redirect-uris";
import { determinedSource } from "@mod/request-source";
import { challengeOf } from "@mod/sender-binding";
import { erasureFence } from "@mod/subject-revocation";
import { type Upstreams, upstreams } from "@mod/upstreams";
import { z } from "zod";
import events from "../audit-events.ts";
import { type CallerCheck, callerFrom, callerTakes } from "../caller/caller.ts";
import { endSessionAt } from "../end-session.ts";
import type { Current, Renewal } from "../renewal/renewal.ts";
import type { Settings } from "../section.ts";

/** The longest `retry-after` a renewal's limit is answered with: a day; a longer one, or none, is left unsaid. */
const longestRetryAfterSeconds = 86_400;

export const base = "/oauth/federation";

type Kind = keyof typeof events;

/** Client metadata: whether the client may receive upstream tokens, and where an upstream logout may return. */
export const clientSection: Section<{
	readonly receives: boolean;
	readonly "post-logout-redirect-uris": readonly string[];
}> = {
	name: "federation-tokens",
	schema: z.strictObject({
		receives: z
			.boolean()
			.prefault(false)
			.describe(
				"Whether the client may be handed its sessions' upstream tokens; only a client the operator registers may.",
			),
		"post-logout-redirect-uris": z
			.array(z.string().refine(registrable, "a URI a client may register to be sent back to"))
			.prefault([])
			.describe(
				"Where an upstream logout this client asks may send the browser back, each matched exactly.",
			),
	}),
};

export interface Flow {
	readonly caller: CallerCheck;
	readonly renewal: Renewal;
	readonly clients: Clients;
	readonly upstreams: Upstreams;
	readonly audit: Audit;
	readonly log: Pick<Log, "warn">;
	/** The erasure fence for a token answered, one fenced write where erasure is enabled: `erased` where the subject is. */
	readonly fence: (subject: string) => Promise<"passed" | "erased">;
}

/** Each outcome short of a token, as the status and error word clients of this route know. */
const refusals: Record<Exclude<Current["kind"], "handed" | "limited">, [number, string]> = {
	not_linked: [404, "federation_not_linked"],
	ineligible: [502, "upstream_token_ineligible"],
	refresh_absent: [410, "refresh_token_absent"],
	reauthenticate: [410, "re_authentication_required"],
	interaction_required: [403, "upstream_interaction_required"],
	failed: [500, "refresh_failed"],
	// The upstream offers no refresh, or the settings no longer hold the IdP: it never will, so log in again.
	not_supported: [410, "refresh_not_supported"],
	lock_timeout: [503, "lock_timeout"],
	unavailable: [503, "temporarily_unavailable"],
};

/** Only an operator's client may be named a receiver. */
const receives = (client: Client | undefined) =>
	client?.registered === true && client.section(clientSection).receives;

/** Answers an IdP's token or logout route under the base path; anything else there is not found. */
export async function federationTokens(flow: Flow, request: HttpRequest): Promise<HttpResponse> {
	const [idp = "", step, ...rest] = request.path.slice(base.length + 1).split("/");
	if (idp === "" || rest.length > 0 || (step !== "token" && step !== "logout")) {
		return jsonAnswer(404, { error: "not_found" });
	}
	try {
		const caller = await flow.caller.accepted(request);
		if (caller.kind === "refused") {
			const { status, error, headers } = caller;
			return jsonAnswer(status, error === undefined ? {} : { error }, { headers });
		}
		const from = determinedSource(request);
		const record = (kind: Kind, attributes: Record<string, string>) =>
			declaredAudit(flow.audit, events).record(kind, {
				subject: caller.subject,
				attributes: {
					idp,
					client: caller.client,
					...attributes,
					...(from ? { source: from } : {}),
				},
			});
		if (step === "logout") return await logout(flow, request, idp, caller, record);
		if (!receives(await flow.clients.find(caller.client))) {
			record("federation.token.failed", { reason: "forbidden" });
			// The token is valid but admits no upstream token: insufficient_scope, in its own scheme (RFC 6750 §3.1).
			return jsonAnswer(
				403,
				{ error: "forbidden" },
				{ headers: challengeOf(caller.tokenType, "insufficient_scope") },
			);
		}
		const current = await flow.renewal.current(caller.session, idp);
		if (current.kind === "limited") {
			const after = current.retryAfterSeconds;
			const said =
				after !== undefined &&
				Number.isInteger(after) &&
				after >= 1 &&
				after <= longestRetryAfterSeconds;
			return jsonAnswer(
				429,
				{ error: "rate_limited" },
				said ? { headers: { "retry-after": String(after) } } : {},
			);
		}
		if (current.kind !== "handed") {
			const [status, error] = refusals[current.kind];
			if (status !== 503 && status !== 404) {
				record("federation.token.failed", { reason: current.kind });
			}
			return jsonAnswer(
				status,
				{ error },
				status === 502 ? { headers: { "retry-after": "300" } } : {},
			);
		}
		// The session may have closed, or fallen short of a requirement, while the upstream answered; a
		// subject erased by then is answered alike: the answer passes only where its subject is not erased.
		if (
			!(await flow.caller.stillEnters(caller)) ||
			(await flow.fence(caller.subject)) === "erased"
		) {
			return jsonAnswer(
				401,
				{ error: "invalid_token" },
				{ headers: { "www-authenticate": 'Bearer error="invalid_token"' } },
			);
		}
		record("federation.token.succeeded", { refreshed: String(current.refreshed) });
		return jsonAnswer(200, {
			access_token: current.accessToken,
			token_type: "Bearer",
			...(current.expiresInSeconds === undefined ? {} : { expires_in: current.expiresInSeconds }),
			...(current.scope.length > 0 ? { scope: current.scope.join(" ") } : {}),
		});
	} catch (error) {
		if (isUnavailable(error)) return jsonAnswer(503, { error: "temporarily_unavailable" });
		throw error;
	}
}

/** Forgets the session's tokens from the IdP first, then sends the browser to the upstream's end of session. */
async function logout(
	flow: Flow,
	request: HttpRequest,
	idp: string,
	caller: { readonly session: string; readonly client: string },
	record: (kind: Kind, attributes: Record<string, string>) => void,
) {
	const asked = request.form.single("post_logout_redirect_uri");
	const state = request.form.single("state");
	const disconnected = await flow.renewal.disconnect(caller.session, idp);
	if (disconnected.kind === "not_linked")
		return jsonAnswer(404, { error: "federation_not_linked" });
	// A return the client did not register, or a client that cannot be read, is dropped quietly.
	const client = await flow.clients.find(caller.client).catch(() => undefined);
	const listed = client?.section(clientSection)["post-logout-redirect-uris"] ?? [];
	const back = asked !== undefined && listed.includes(asked) ? asked : undefined;
	// The hint is the upstream's ID token, which the answer's location shows the caller: a receiver's alone.
	const location = endSessionAt(
		flow.upstreams,
		idp,
		receives(client) ? disconnected.idToken : undefined,
		{
			...(back ? { postLogoutRedirectUri: back } : {}),
			...(state === undefined ? {} : { state }),
		},
		flow.log,
	);
	record("federation.logout.succeeded", { redirected: String(location !== undefined) });
	if (location === undefined) return jsonAnswer(200, { disconnected: true });
	return { status: 303, headers: { ...noStore, location } };
}

/** What `routesIn` takes from the build context, and its caller check's. */
export const routesTakes = [clients, upstreams, audit, erasureFence, ...callerTakes] as const;

/** The route over the build context, its caller check and its contracts taken here, answering with `renewal`. */
export async function routesIn(c: BuildContext<Settings>, renewal: Renewal): Promise<Route> {
	const fenced = await c.get(erasureFence);
	const flow: Flow = {
		caller: await callerFrom(c),
		renewal,
		clients: await c.get(clients),
		upstreams: await c.get(upstreams),
		audit: await c.get(audit),
		log: c.log,
		// Each answer's own receipt, written where erasure is enabled: 128 fresh random bits.
		fence: (subject) =>
			fenced.fence(subject, Buffer.from(c.random.bytes(16)).toString("base64url")),
	};
	// Told at every start by client: each is handed its sessions' upstream tokens.
	for (const client of flow.clients.registered()) {
		if (receives(client)) c.log.warn("federation-tokens.receives", { client: client.id });
	}
	const window = { limit: c.section.requests, ms: c.section.window * 1000 };
	return {
		method: "POST",
		path: `${base}/*`,
		uses: [use(requestsPerSource, { name: "federation-tokens", window })],
		crossSite: "A client's own call, authenticated as that client; it reads no cookie.",
		handle: (request) => federationTokens(flow, request),
	};
}
