import clientAllowanceModule from "@mod/client-allowance/module";
import { allowancesFor } from "@mod/client-allowance/testing";
import clientsModule from "@mod/clients/module";
import { clientsConfig, confidentialClient, publicClient } from "@mod/clients/testing";
import externalJwtModule from "@mod/external-jwt/module";
import { testSigner } from "@mod/external-jwt/testing";
import http from "@mod/http/module";
import { httpConfig } from "@mod/http/testing";
import httpServer from "@mod/http-server/module";
import issuerModule from "@mod/issuer/module";
import { issuerConfig } from "@mod/issuer/testing";
import { assemble, defineModule, isUnavailable, kernelConfig, Unavailable } from "@mod/kernel";
import { quietRuntime } from "@mod/kernel/testing";
import outboundModule from "@mod/outbound/module";
import { thumbprint } from "@mod/public-keys";
import secretHashModule from "@mod/secret-hash/module";
import { simulatedStore } from "@mod/store/testing";
import { revocations } from "@mod/subject-revocation";
import { subjectRevocationStandIn } from "@mod/subject-revocation/testing";
import { tlsOptionsForTests } from "@mod/tls-options/testing";
import { tokenEndpointLocation } from "@mod/token-endpoint";
import { grantCaller, grantCalls } from "@mod/token-endpoint/testing";
import { tokensStandIn } from "@mod/tokens/testing";
import { describe, expect, it } from "vitest";
import {
	linkedSubjects,
	type SignerKeys,
	type SignerProofs,
	signerKeys,
	signerProofs,
	signerProofTypes,
	spentAssertions,
} from "../../contract.ts";
import jwtBearer, { jwtBearerGrantType } from "../../module.ts";

const now = 1_800_000_000_000;
const seconds = now / 1000;
const issuer = "https://as.example";
const typ = "test-proof+jwt";
const devices = "https://devices.example";
const phones = "https://phones.example";
const signer = await testSigner("EdDSA");
const second = await testSigner("EdDSA");
const stranger = await testSigner("EdDSA");
const own = await thumbprint(signer.jwk);

type Answer = Awaited<ReturnType<SignerKeys["keysOf"]>>;
type Ask = Parameters<SignerProofs["verify"]>[1];
const linked = { issuer: devices, subject: "linked", upstream: "devices" };

async function serve(
	given: {
		readonly entry?: Record<string, unknown>;
		readonly more?: readonly Record<string, unknown>[];
		readonly perSigner?: boolean;
	} = {},
) {
	const state = {
		answer: { kind: "keys", keys: [signer.jwk], algorithms: ["EdDSA"] } as Answer,
		down: undefined as "keys" | "subjects" | undefined,
		subject: "alice" as string | undefined,
		asked: [] as unknown[],
		saved: 0,
	};
	const parts = defineModule({ name: "parts", replicaSafe: false, takes: [] }, (m) => [
		m.provide(tokenEndpointLocation).by(() => ({ url: `${issuer}/oauth/token` })),
		m.provide(spentAssertions).by(() => ({
			save: async () => {
				state.saved += 1;
				return "created" as const;
			},
		})),
		m.contribute(signerProofTypes).by(() => ({ typ })),
		m.contribute(linkedSubjects).by(() => ({
			declaredBy: "parts",
			subjectOf: async (upstream, sub) => {
				if (state.down === "subjects") throw new Unavailable("users");
				state.asked.push([upstream, sub]);
				return state.subject === undefined
					? { kind: "none" }
					: { kind: "subject", subject: state.subject };
			},
		})),
		...[devices, phones].map((iss) =>
			m.contribute(signerKeys).by(() => ({
				issuer: iss,
				...(given.perSigner === false ? {} : { perSigner: true as const }),
				keysOf: async (asked) => {
					if (state.down === "keys") throw new Unavailable("keys");
					state.asked.push(asked);
					return state.answer;
				},
			})),
		),
	]);
	const entries = [
		{ ...linked, ...given.entry },
		{ ...linked, issuer: phones, upstream: "phones" },
	];
	const app = await assemble({
		modules: [
			http,
			httpServer,
			tokensStandIn(),
			issuerModule,
			clientsModule,
			secretHashModule,
			grantCaller,
			clientAllowanceModule,
			outboundModule,
			tlsOptionsForTests,
			externalJwtModule,
			simulatedStore().module,
			subjectRevocationStandIn,
			jwtBearer,
			parts,
		],
		config: {
			...kernelConfig(),
			...httpConfig({ "public-origin": issuer }),
			...issuerConfig({ url: issuer }),
			...clientsConfig([
				confidentialClient({
					id: "app",
					sections: allowancesFor({ grants: [jwtBearerGrantType], scopes: ["read"] }),
				}),
				publicClient({
					id: "agents",
					sections: allowancesFor({ grants: [jwtBearerGrantType], scopes: ["read"] }),
				}),
			]),
			"jwt-bearer": { issuers: [...entries, ...(given.more ?? [])] },
		},
		runtime: quietRuntime({ clock: { now: () => now } }),
	});
	const proofs = app.get(signerProofs);
	const verify = (proof: string, ask: Partial<Ask> = {}) =>
		proofs.verify(proof, { typ, entries: [devices], maxLifetimeMs: 60_000, ...ask });
	return { app, state, proofs, verify };
}

const claims = { iss: devices, sub: "device-1", aud: issuer, iat: seconds, exp: seconds + 60 };
const proof = (more: Record<string, unknown> = {}, header = {}, by = signer) =>
	by.sign({ ...claims, ...more }, { typ, ...header });
const untrusted = { kind: "invalid", reason: "untrusted signer" };

describe("a signer's proof", () => {
	it("names its entry, its signer and the subject linked to it, with every claim, and uses nothing up", async () => {
		const s = await serve();
		s.state.answer = {
			kind: "keys",
			keys: [{ ...signer.jwk, kid: "k1" }],
			algorithms: ["EdDSA"],
		};
		const sent = await proof({ purpose: "login", jti: "j-1" }, { kid: "k1" });
		const proved = {
			kind: "proved",
			entry: devices,
			signer: "device-1",
			subject: "alice",
			hardware: false,
			claims: { ...claims, purpose: "login", jti: "j-1" },
		};
		expect(await s.verify(sent)).toEqual(proved);
		expect(await s.verify(sent)).toEqual(proved);
		expect(s.state.asked.slice(0, 2)).toEqual([
			{ subject: "device-1", kid: "k1" },
			["devices", "device-1"],
		]);
		expect(s.state.saved).toBe(0);
		// The same proof is worth no token.
		const params = { grant_type: jwtBearerGrantType, assertion: sent };
		expect(await s.app.get(grantCalls).call(jwtBearerGrantType, "app", params)).toMatchObject({
			error: "invalid_grant",
			description: "untrusted signer",
		});
	});

	it("says hardware only where the answer says it of its keys", async () => {
		const s = await serve();
		for (const [said, hardware] of [
			[true, true],
			[undefined, false],
			["yes", false],
		]) {
			s.state.answer = {
				kind: "keys",
				keys: [signer.jwk],
				algorithms: ["EdDSA"],
				...(said === undefined ? {} : { hardware: said }),
			} as Answer;
			expect(await s.verify(await proof()), String(said)).toMatchObject({ hardware });
		}
	});

	it("is refused for another type, signer, key, audience or time, or without its times", async () => {
		const s = await serve();
		const refused = {
			"an assertion's type": [await proof({}, { typ: "JWT" }), "untrusted signer"],
			"no type": [await proof({}, { typ: undefined }), "untrusted signer"],
			"another's key": [await proof({}, {}, stranger), "untrusted signer"],
			"an issuer no entry names": [
				await proof({ iss: "https://other.example" }),
				"untrusted signer",
			],
			"an entry not asked": [await proof({ iss: phones }), "untrusted signer"],
			"no JWT": ["text", "untrusted signer"],
			"the token endpoint's audience": [
				await proof({ aud: `${issuer}/oauth/token` }),
				"wrong audience",
			],
			"one audience of two": [
				await proof({ aud: [issuer, "https://other.example"] }),
				"wrong audience",
			],
			"no iat": [await proof({ iat: undefined }), "missing or malformed claims"],
			"no exp": [await proof({ exp: undefined }), "malformed assertion"],
			expired: [await proof({ iat: seconds - 90, exp: seconds - 30 }), "expired"],
			"a longer life than asked": [await proof({ exp: seconds + 61 }), "lives too long"],
		};
		for (const [name, [sent, reason]] of Object.entries(refused)) {
			expect(await s.verify(String(sent)), name).toEqual({ kind: "invalid", reason });
		}
		expect(await s.verify(await proof({ aud: [issuer] }))).toMatchObject({ kind: "proved" });
		s.state.answer = { kind: "none" };
		expect(await s.verify(await proof())).toEqual(untrusted);
	});

	it("is held to its entry's own lifetime and conditions, its subject and the subject's boundary", async () => {
		const s = await serve({
			entry: { "max-assertion-lifetime": "20s", conditions: { "subject-prefix": "device-" } },
		});
		const brief = { exp: seconds + 20 };
		expect(await s.verify(await proof())).toMatchObject({ reason: "lives too long" });
		expect(await s.verify(await proof({ ...brief, sub: "tablet-1" }))).toMatchObject({
			reason: "assertion does not meet its issuer's conditions",
		});
		expect(await s.verify(await proof(brief))).toMatchObject({ kind: "proved" });
		s.state.subject = undefined;
		expect(await s.verify(await proof(brief))).toMatchObject({ reason: "unknown subject" });
		s.state.subject = "alice";
		await s.app.get(revocations).record("alice");
		expect(await s.verify(await proof(brief))).toMatchObject({ reason: "assertion revoked" });
	});

	it("is verified only by a key the caller holds to, none held never read as all", async () => {
		const s = await serve();
		s.state.answer = { kind: "keys", keys: [signer.jwk, second.jwk], algorithms: ["EdDSA"] };
		// Two keys of one algorithm and no kid: which one signed is not told apart.
		expect(await s.verify(await proof())).toEqual(untrusted);
		const seen: string[] = [];
		const holds = (thumb: string) => {
			seen.push(thumb);
			return thumb === own;
		};
		expect(await s.verify(await proof(), { holds })).toMatchObject({ kind: "proved" });
		expect(seen).toEqual([own, await thumbprint(second.jwk)]);
		expect(await s.verify(await proof({}, {}, second), { holds })).toEqual(untrusted);
		expect(await s.verify(await proof(), { holds: () => false })).toEqual(untrusted);
	});

	it("is bound to its entry's client where the caller names one, and to none where it does not", async () => {
		const s = await serve({ entry: { client: "agents" } });
		expect(await s.verify(await proof(), { client: "agents" })).toMatchObject({ kind: "proved" });
		expect(await s.verify(await proof(), { client: "app" })).toEqual({
			kind: "invalid",
			reason: "assertion is for another client",
		});
		expect(await s.verify(await proof())).toMatchObject({ kind: "proved" });
		// A client one entry names takes no other's.
		const other = await proof({ iss: phones });
		expect(await s.verify(other, { client: "agents", entries: [phones] })).toMatchObject({
			reason: "assertion is for another client",
		});
	});

	it("names a self-issued signer by its key's thumbprint", async () => {
		const s = await serve({
			entry: { "subject-is-key-thumbprint": true, "self-issued-prefix": "urn:device:" },
		});
		const self = `urn:device:${own}`;
		expect(await s.verify(await proof({ iss: self, sub: self }))).toMatchObject({
			kind: "proved",
			entry: devices,
			signer: own,
		});
		expect(await s.verify(await proof())).toEqual(untrusted);
	});

	it("is unavailable where the keys, the subject or the boundary cannot be told", async () => {
		const s = await serve();
		for (const down of ["keys", "subjects"] as const) {
			s.state.down = down;
			await expect(s.verify(await proof()), down).rejects.toSatisfy(isUnavailable);
		}
	});

	it("throws for a type no module declares, which the grant would take as an assertion", async () => {
		const s = await serve();
		const other = "other+jwt";
		await expect(s.verify(await proof({}, { typ: other }), { typ: other })).rejects.toThrow(
			TypeError,
		);
	});
});

describe("the entries whose signers can prove", () => {
	it("are the linked ones whose contributed keys are each signer's own, or named by thumbprint", async () => {
		const s = await serve();
		expect(s.proofs.proving(devices)).toEqual({ kind: "proving" });
		const shared = await serve({ perSigner: false });
		expect(shared.proofs.proving(devices)).toEqual({
			kind: "refused",
			reason: "its keys are not told to be each signer's own",
		});
		expect(await shared.verify(await proof())).toEqual(untrusted);
		const thumb = await serve({
			perSigner: false,
			entry: { "subject-is-key-thumbprint": true },
		});
		expect(thumb.proofs.proving(devices)).toEqual({ kind: "proving" });
	});

	it("are none written with their keys, read as-is, of the ID-JAG profile, or not trusted", async () => {
		const keys = [{ alg: "EdDSA", "public-key": signer.pem }];
		const s = await serve({
			more: [
				{ issuer: "https://written.example", subject: "linked", upstream: "written", keys },
				{
					issuer: "https://fetched.example",
					subject: "linked",
					upstream: "fetched",
					"jwks-uri": "https://fetched.example/keys",
				},
			],
			entry: { subject: "as-is", upstream: undefined },
		});
		const reasons = {
			"https://written.example": "its keys are not contributed",
			"https://fetched.example": "its keys are not contributed",
			[devices]: "its subject is not linked",
			"https://unknown.example": "no trusted issuer has this name",
		};
		for (const [entry, reason] of Object.entries(reasons)) {
			expect(s.proofs.proving(entry), entry).toEqual({ kind: "refused", reason });
		}
		expect(await s.verify(await proof())).toEqual(untrusted);
	});
});
