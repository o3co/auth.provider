import { algorithmsSetting, knownAlgorithms } from "@mod/external-jwt";
import { setting } from "@mod/kernel";
import { destinationRefusal, type OutboundRefusals } from "@mod/outbound-policy";
import { credentialSetting } from "@mod/upstream-client";
import { urlSetting, urlsChecked } from "@mod/url-setting";
import { z } from "zod";
import { assertionAlgorithms } from "./client-assertion/assertion.ts";

/** A tenant, application or object ID as Microsoft writes one: a GUID, in any case. */
export const guid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

/** The tenant Microsoft keeps personal accounts in, one for everyone. */
const personalAccounts = "9188040d-6c67-4c5b-b112-36a304b66dad";

const section = z.strictObject({
	tenants: z
		.array(
			z
				.string()
				.regex(guid, "a tenant ID: a GUID")
				.toLowerCase()
				.refine((id) => id !== personalAccounts, "a tenant of work accounts, not personal ones"),
		)
		.min(1)
		.max(1, "one tenant: give each other tenant an IdP name of its own")
		.describe(
			"The Entra tenant whose directory's users log in, its guests among them, by its tenant ID; exactly one.",
		),
	"client-id": z
		.string()
		.regex(guid, "an application (client) ID: a GUID")
		.toLowerCase()
		.describe(
			"The application (client) ID of the app registration, whose ID tokens must carry the optional claims `auth_time` and `amr`.",
		),
	certificate: credentialSetting.describe(
		"The certificate uploaded to the app registration, as PEM; Entra judges its dates.",
	),
	"private-key": credentialSetting.describe(
		"The certificate's own key, as PKCS8 PEM, RSA of 2048 bits or more, that signs the client's assertions.",
	),
	"client-assertion-alg": z
		.enum(assertionAlgorithms)
		.prefault("PS256")
		.describe("The algorithm the client's assertions are signed with."),
	"client-assertion-lifetime": setting
		.duration("s")
		.pipe(z.number().int().min(300).max(600))
		.prefault("5m")
		.describe("How long a client's assertion is good for: 5m to 10m, as Entra asks."),
	authority: urlSetting({ schemes: ["https"], loopbackHttp: true, origin: true })
		.prefault("https://login.microsoftonline.com")
		.describe(
			"The origin every Entra endpoint and key set is under, and the one its issuer names; Microsoft's global cloud unless named.",
		),
	algorithms: algorithmsSetting(knownAlgorithms, ["RS256"])
		.refine((algs) => algs.filter((alg) => /^[RP]S/.test(alg)).length <= 1, {
			message: "one RSA algorithm at most: Entra's keys do not say which of two they sign by",
		})
		.describe(
			"The algorithms Entra's id_tokens may be signed with: asymmetric ones only, one RSA one at most, RS256 by default, the one Entra signs with.",
		),
	"clock-skew": setting
		.duration("s")
		.pipe(z.number().int().min(0).max(300))
		.prefault("30s")
		.describe("How far Entra's clock may be from ours, for its id_token's times: 0s to 5m."),
});

/**
 * The section; boot is refused on an authority, Microsoft's own included, that outbound's
 * destination policy refuses with its host alone.
 */
export const settingsOf = (refusals: OutboundRefusals) =>
	section.superRefine(
		urlsChecked((url, hosts) => destinationRefusal(refusals, url, { hosts }), {
			urls: (s) => [s.authority],
			sent: (s) => ({
				authority: { url: s.authority, hosts: [new URL(s.authority).hostname] },
			}),
		}),
	);

export type Settings = z.output<typeof section>;
