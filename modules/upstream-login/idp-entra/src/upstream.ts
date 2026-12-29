import type { ExternalJwt } from "@mod/external-jwt";
import type { Clock, Log, Random } from "@mod/kernel";
import { jsonObjectOf, type Outbound } from "@mod/outbound";
import {
	authorizationUrl,
	endSessionUrl,
	guarded,
	idTokenReaderOf,
	tokenAnswerOf,
	tokenPostOf,
} from "@mod/upstream-client";
import { type Upstream, UpstreamRefused } from "@mod/upstreams";
import { assertionOf } from "./client-assertion/assertion.ts";
import { guid, type Settings } from "./settings.ts";

/** What brings the claims read here; no email is asked for. */
const scopes = ["openid", "profile"];

/** Why a login whose id_token holds is still refused: what the card names, and never a value. */
type Reason = "directory_id" | "tenant" | "auth_time" | "amr";

/** A directory ID in the one form a subject is written in; undefined for anything else. */
const directoryId = (value: unknown) =>
	typeof value === "string" && guid.test(value) ? value.toLowerCase() : undefined;

const isTexts = (value: unknown): value is readonly string[] =>
	Array.isArray(value) && value.every((one) => typeof one === "string");

/** One Entra tenant at its own endpoints, without discovery. */
export function opened(
	s: Settings,
	outbound: Outbound,
	jwt: ExternalJwt,
	at: { readonly clock: Clock; readonly random: Random; readonly log: Log; readonly idp: string },
): Upstream {
	// The settings hold exactly one.
	const [tenant] = s.tenants;
	if (tenant === undefined) throw new Error("no tenant");
	const base = `${s.authority}/${tenant}`;
	const issuer = `${base}/v2.0`;
	const token = `${base}/oauth2/v2.0/token`;
	const hosts = [new URL(s.authority).hostname];
	const client = s["client-id"];
	const skewMs = s["clock-skew"] * 1000;
	const idTokenOf = idTokenReaderOf(
		jwt,
		{
			issuer,
			client,
			jwks: { url: `${base}/discovery/v2.0/keys`, hosts },
			algorithms: s.algorithms,
			skewMs,
			// Entra verifies no email, and none is handed on.
			emailVerified: [],
			what: "idp-entra",
		},
		at.clock,
	);
	const assertion = assertionOf(
		{
			clientId: client,
			audience: token,
			certificate: s.certificate,
			privateKey: s["private-key"],
			alg: s["client-assertion-alg"],
			lifetimeSeconds: s["client-assertion-lifetime"],
		},
		at,
	);
	const post = tokenPostOf(outbound, token, { id: client, assertion }, { hosts });
	const refused = (reason: Reason) => {
		at.log.warn("idp-entra.login_refused", { idp: at.idp, reason });
		return new UpstreamRefused();
	};
	return {
		issuer,
		clockSkewMs: skewMs,
		authorizationUrl: (start) =>
			authorizationUrl(
				`${base}/oauth2/v2.0/authorize`,
				start,
				{ clientId: client, scopes },
				{
					nonce: start.nonce,
					...(start.prompt === undefined ? {} : { prompt: start.prompt }),
					...(start.maxAgeSeconds === undefined ? {} : { max_age: String(start.maxAgeSeconds) }),
				},
			),
		exchange: (exchange) =>
			guarded(async () => {
				// Entra sends no `iss`; one that names another issuer is refused before its code is used.
				if (exchange.iss !== undefined && exchange.iss !== issuer) throw new UpstreamRefused();
				const answer = await post({
					grant_type: "authorization_code",
					code: exchange.code,
					redirect_uri: exchange.redirectUri,
					code_verifier: exchange.verifier,
				});
				const { tokens, idToken } = tokenAnswerOf(jsonObjectOf(answer), scopes);
				if (!idToken) throw new UpstreamRefused();
				const { login, claims } = await idTokenOf(idToken, exchange.nonce, tokens.accessToken);
				const [tid, oid] = [directoryId(claims.tid), directoryId(claims.oid)];
				if (tid === undefined || oid === undefined) throw refused("directory_id");
				if (tid !== tenant) throw refused("tenant");
				const { authenticatedAt } = login;
				if (authenticatedAt === undefined) throw refused("auth_time");
				if (!isTexts(claims.amr)) throw refused("amr");
				const name = login.profile?.name;
				return {
					subject: `${tid}:${oid}`,
					amr: claims.amr,
					authenticatedAt,
					...(name === undefined ? {} : { profile: { name } }),
					tokens: { ...tokens, idToken },
				};
			}),
		endSession: (ending) =>
			endSessionUrl(`${base}/oauth2/v2.0/logout`, { ...ending, clientId: client }),
	};
}
