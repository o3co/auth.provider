import { isUnavailable, Unavailable } from "@mod/kernel";
import {
	type JsonAnswer,
	jsonObjectOf,
	type Narrower,
	type Outbound,
	type OutboundResponse,
} from "@mod/outbound";
import {
	type AuthorizationStart,
	type UpstreamRefresh,
	UpstreamRefused,
	type UpstreamTokens,
} from "@mod/upstreams";
import { urlSetting } from "@mod/url-setting";
import { z } from "zod";
import { basicAuthorization } from "./basic.ts";

export { type IdTokenLogin, type IdTokenRules, idTokenReaderOf } from "./id-token/reader.ts";

/** An endpoint an IdP's settings name. */
export const endpointSetting = urlSetting({ schemes: ["https", "http"] });

/** One scope an IdP's settings ask for (RFC 6749 §3.3). */
export const scopeSetting = z.string().regex(/^[\x21\x23-\x5b\x5d-\x7e]+$/);

/** A credential an IdP's settings name, sent form-urlencoded, which half a surrogate pair cannot be. */
export const credentialSetting = z
	.string()
	.refine((value) => value.trim() !== "", "not blank")
	.refine((value) => value.isWellFormed(), "well-formed text");

/** The client's ID and secret an IdP's settings name; a type adds its own settings by `extend`. */
export const clientSetting = z.strictObject({
	"client-id": credentialSetting.describe(
		"The client ID this provider is registered under at the IdP.",
	),
	"client-secret": credentialSetting.describe(
		"The client secret the IdP gave this provider, sent to its token endpoint.",
	),
});

/** Runs a type's call; throws only UpstreamRefused or Unavailable, so no library text reaches federation. */
export async function guarded<T>(run: () => Promise<T>): Promise<T> {
	try {
		return await run();
	} catch (error) {
		if (isUnavailable(error) || UpstreamRefused.is(error)) throw error;
		// Anything else, such as a destination outbound refuses, is the upstream refusing.
		throw new UpstreamRefused();
	}
}

/** A start's authorization URL: federation's request, then a type's own parameters of other names. */
export function authorizationUrl(
	endpoint: string,
	start: AuthorizationStart,
	client: { readonly clientId: string; readonly scopes: readonly string[] },
	own: Readonly<Record<string, string>> = {},
): string {
	const url = new URL(endpoint);
	const request = {
		response_type: "code",
		client_id: client.clientId,
		redirect_uri: start.redirectUri,
		scope: client.scopes.join(" "),
		state: start.state,
		code_challenge: start.challenge,
		code_challenge_method: start.challengeMethod,
	};
	const added = Object.entries(own).filter(([name]) => !Object.hasOwn(request, name));
	for (const [name, value] of [...Object.entries(request), ...added])
		url.searchParams.set(name, value);
	return url.href;
}

/** What `schema` reads in an upstream's answer; anything else is the upstream refusing. */
export function answerOf<T>(read: JsonAnswer, schema: z.ZodType<T>): T {
	// No JSON object of a 200 is the upstream refusing, whatever the schema takes.
	if (read.kind !== "object") throw new UpstreamRefused();
	const parsed = schema.safeParse(read.value);
	if (!parsed.success) throw new UpstreamRefused();
	return parsed.data;
}

const tokenAnswer = z.looseObject({
	access_token: z.string().min(1),
	token_type: z.string().min(1),
	refresh_token: z.string().min(1).optional(),
	expires_in: z.number().int().nonnegative().optional(),
	scope: z.string().optional(),
	id_token: z.string().min(1).optional(),
});

/**
 * A token endpoint's answer: its tokens, and apart its id_token, which the type checks before it
 * hands it on. A scope left out is the one `asked` (RFC 6749 §5.1); with `asked` left out, it refuses.
 */
export function tokenAnswerOf(
	read: JsonAnswer,
	asked?: readonly string[],
): { readonly tokens: UpstreamTokens; readonly idToken?: string } {
	const answer = answerOf(read, tokenAnswer);
	const scope = answer.scope?.split(" ").filter(Boolean) ?? asked;
	if (scope === undefined) throw new UpstreamRefused();
	return {
		tokens: {
			accessToken: answer.access_token,
			tokenType: answer.token_type,
			...(answer.refresh_token === undefined ? {} : { refreshToken: answer.refresh_token }),
			...(answer.expires_in === undefined ? {} : { expiresInSeconds: answer.expires_in }),
			scope,
		},
		...(answer.id_token === undefined ? {} : { idToken: answer.id_token }),
	};
}

/** The `error` a 400 answer names (RFC 6749 §5.2); any other answer names none. */
function errorOf(answer: OutboundResponse): unknown {
	const body = jsonObjectOf(answer, 400);
	return body.kind === "object" ? body.value.error : undefined;
}

/** The errors by which an upstream asks the user to act there first (OpenID Connect Core §3.1.2.6). */
const asksTheUser = new Set([
	"interaction_required",
	"login_required",
	"consent_required",
	"account_selection_required",
]);

/** `retry-after` as delta-seconds only (RFC 9110 §10.2.3); an empty or other value is none. */
function retryAfterOf(value: string | undefined): number | undefined {
	if (value === undefined || !/^[0-9]+$/.test(value)) return undefined;
	const seconds = Number(value);
	return Number.isSafeInteger(seconds) ? seconds : undefined;
}

/**
 * A token endpoint's answer to a refresh; `what` names the upstream that is unavailable. An
 * id_token in it is not checked, so it is not handed on.
 */
export function refreshAnswerOf(
	answer: OutboundResponse,
	asked: readonly string[],
	what: string,
): UpstreamRefresh {
	if (answer.status === 429) {
		const seconds = retryAfterOf(answer.headers.get("retry-after"));
		return { kind: "limited", ...(seconds === undefined ? {} : { retryAfterSeconds: seconds }) };
	}
	if (answer.status >= 500) throw new Unavailable(what);
	const error = errorOf(answer);
	if (error === "invalid_grant") return { kind: "invalid_grant" };
	if (typeof error === "string" && asksTheUser.has(error)) return { kind: "interaction_required" };
	return { kind: "refreshed", tokens: tokenAnswerOf(jsonObjectOf(answer), asked).tokens };
}

/** How a client authenticates at the token endpoint (RFC 6749 §2.3.1): HTTP Basic, or its ID and secret in the form. */
export type TokenAuth = "basic" | "form";

/**
 * A client at the token endpoint: by its secret, sent as `auth` says, or by an assertion, a JWT made
 * for this endpoint that stands in place of one (RFC 7523 §2.2).
 */
export type TokenClient =
	| { readonly id: string; readonly auth: TokenAuth; readonly secret: () => Promise<string> }
	| { readonly id: string; readonly assertion: () => Promise<string> };

/** How the client authenticates one post: the fields it adds to the form, or HTTP Basic. */
async function authenticationOf(
	client: TokenClient,
): Promise<{ readonly fields?: Readonly<Record<string, string>>; readonly credential?: string }> {
	if ("assertion" in client) {
		return {
			fields: {
				client_id: client.id,
				client_assertion_type: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
				client_assertion: await client.assertion(),
			},
		};
	}
	const secret = await client.secret();
	return client.auth === "form"
		? { fields: { client_id: client.id, client_secret: secret } }
		: { credential: basicAuthorization(client.id, secret) };
}

/**
 * Posts a grant to the token endpoint, form-urlencoded, with the client's secret or assertion: the
 * only request either goes in. It is asked for at each post, so one signed per call is fresh.
 */
export function tokenPostOf(
	outbound: Outbound,
	endpoint: string,
	client: TokenClient,
	narrower: Narrower,
): (grant: Readonly<Record<string, string>>) => Promise<OutboundResponse> {
	return async (grant) => {
		const { fields, credential } = await authenticationOf(client);
		return outbound.fetch(
			endpoint,
			{
				method: "POST",
				headers: {
					"content-type": "application/x-www-form-urlencoded",
					accept: "application/json",
				},
				body: new URLSearchParams({ ...grant, ...fields }).toString(),
				...(credential === undefined ? {} : { credential }),
			},
			narrower,
		);
	};
}

/**
 * An end-session URL (RP-Initiated Logout): the parameters it fixes, each where given, then a type's
 * own parameters of other names, so a type never replaces or places a fixed one.
 */
export function endSessionUrl(
	endpoint: string,
	at: {
		readonly idTokenHint?: string;
		readonly postLogoutRedirectUri?: string;
		readonly state?: string;
		readonly clientId?: string;
	},
	own: Readonly<Record<string, string>> = {},
): string {
	const url = new URL(endpoint);
	const fixed = {
		id_token_hint: at.idTokenHint,
		post_logout_redirect_uri: at.postLogoutRedirectUri,
		state: at.state,
		client_id: at.clientId,
	};
	const added = Object.entries(own).filter(([name]) => !Object.hasOwn(fixed, name));
	for (const [name, value] of [...Object.entries(fixed), ...added]) {
		if (value) url.searchParams.set(name, value);
	}
	return url.href;
}
