import externalJwtModule from "@mod/external-jwt/module";
import { testSigner } from "@mod/external-jwt/testing";
import { assemble, contract, defineModule, kernelConfig } from "@mod/kernel";
import { quietRuntime, recordingLog } from "@mod/kernel/testing";
import { outbound } from "@mod/outbound";
import { outboundRefusals } from "@mod/outbound-policy";
import { type IdpType, idpTypes } from "@mod/upstreams";
import { expect, it } from "vitest";
import idpEntra from "../src/module.ts";
import { credentialOf } from "./fixtures/certificates.ts";

it("logs a refused login under the name its IdP is configured by, on the log it was given", async () => {
	const [tenant, client] = [
		"72f988bf-86f1-41af-91ab-2d7cd011db47",
		"aaaaaaaa-0000-4000-8000-00000000000a",
	];
	const [entra, credential] = await Promise.all([testSigner("RS256", "e1"), credentialOf("rsa")]);
	const seconds = Math.floor(Date.now() / 1000);
	const iss = `https://login.test/${tenant}/v2.0`;
	const claims = { iss, sub: "s", aud: client, nonce: "n", iat: seconds, exp: seconds + 300 };
	const token = { access_token: "at", token_type: "Bearer", id_token: await entra.sign(claims) };
	const types = contract<readonly IdpType[]>("types");
	const recorded = recordingLog();
	const app = await assemble({
		modules: [
			defineModule({ name: "outbound", replicaSafe: false, takes: [] }, (m) => [
				m.provide(outbound).by(() => ({
					fetch: async (url) => ({
						status: 200,
						headers: new Map(),
						body: new TextEncoder().encode(
							JSON.stringify(url.endsWith("/keys") ? { keys: [entra.jwk] } : token),
						),
					}),
				})),
				m.provide(outboundRefusals).by(() => ({ explained: () => undefined })),
			]),
			externalJwtModule,
			idpEntra,
			defineModule({ name: "types", replicaSafe: true, takes: [idpTypes] }, (m) => [
				m.provide(types).by((c) => c.collect(idpTypes)),
			]),
		],
		config: kernelConfig(),
		runtime: quietRuntime({ log: recorded.log }),
	});
	const [type] = app.get(types);
	const redirectUri = "https://as.example/session/oauth/federation/staff/callback";
	const settings = type?.settings.parse({
		tenants: [tenant],
		"client-id": client,
		certificate: credential.cert,
		"private-key": credential.key,
		authority: "https://login.test",
	});
	const upstream = await type?.open(settings, { idp: "staff", redirectUri });
	const code = { code: "c", verifier: "v", nonce: "n", redirectUri, iss: undefined };
	await expect(upstream?.exchange(code)).rejects.toThrow("upstream refused");
	expect(recorded.lines().filter((line) => line.event.startsWith("idp-entra."))).toEqual([
		{
			level: "warn",
			event: "idp-entra.login_refused",
			fields: { idp: "staff", reason: "directory_id" },
		},
	]);
});
