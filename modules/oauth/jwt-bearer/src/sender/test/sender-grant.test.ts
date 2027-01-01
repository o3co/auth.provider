import { generateKeyPairSync, type KeyObject } from "node:crypto";
import clientAllowanceModule from "@mod/client-allowance/module";
import { allowancesFor } from "@mod/client-allowance/testing";
import { clients } from "@mod/clients";
import clientsModule from "@mod/clients/module";
import { clientsConfig, publicClient } from "@mod/clients/testing";
import externalJwtModule from "@mod/external-jwt/module";
import { type Grant, type GrantInput, type GrantOutcome, grants } from "@mod/grants";
import http from "@mod/http/module";
import { httpConfig } from "@mod/http/testing";
import httpServer from "@mod/http-server/module";
import issuerModule from "@mod/issuer/module";
import { issuerConfig } from "@mod/issuer/testing";
import { assemble, contract, defineModule, kernelConfig, type Module } from "@mod/kernel";
import { quietRuntime, recordingLog } from "@mod/kernel/testing";
import outboundModule from "@mod/outbound/module";
import { memoryRecords } from "@mod/records/testing";
import secretHashModule from "@mod/secret-hash/module";
import { type SenderBinding, senderBindings } from "@mod/sender-binding";
import senderBindingModule from "@mod/sender-binding/module";
import { simulatedStore } from "@mod/store/testing";
import { subjectRevocationStandIn } from "@mod/subject-revocation/testing";
import { tlsOptionsForTests } from "@mod/tls-options/testing";
import { tokenEndpointLocation } from "@mod/token-endpoint";
import { grantCaller, grantCalls, grantInput } from "@mod/token-endpoint/testing";
import { tokens } from "@mod/tokens";
import { tokensStandIn } from "@mod/tokens/testing";
import { calculateJwkThumbprint, exportJWK, SignJWT } from "jose";
import { describe, expect, it } from "vitest";
import {
	jtiLedgers,
	linkedSubjects,
	type SignerKeys,
	signerKeys,
	spentAssertions,
} from "../../contract.ts";
import jwtBearer from "../../module.ts";

const now = 1_800_000_000_000;
const issuer = "https://as.example";
const devices = "https://devices.example";
const grantType = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const pem = (k: KeyObject) => k.export({ format: "pem", type: "spki" }).toString();
const thumbOf = async (k: KeyObject) => calculateJwkThumbprint(await exportJWK(k), "sha256");

/** Two keys of one device, and another device's of the same issuer. */
const first = generateKeyPairSync("ed25519");
const second = generateKeyPairSync("ed25519");
const other = generateKeyPairSync("ed25519");

const unwritten = { issuer: devices, subject: "linked", upstream: "device" };
const linked = { ...unwritten, "sender-proves-signer-key": false };
const required = { ...unwritten, "sender-proves-signer-key": true };

/** A kind as `dpop` declares itself (its confirmation a key's thumbprint), or as `mtls` does. */
const kindOf = (member: string, tokenType: string, provesKey: boolean) =>
	defineModule({ name: `kind-${member}`, replicaSafe: true, takes: [] }, (m) => [
		m.contribute(senderBindings).by(
			(): SenderBinding => ({
				member,
				tokenType,
				name: member,
				...(provesKey ? { provesKey: true } : {}),
				read: async () => ({ kind: "absent" }),
			}),
		),
	]);
const dpop = kindOf("jkt", "DPoP", true);
const mtls = kindOf("x5t#S256", "Bearer", false);

/** The grant as composed, for calling its `identify` as the token endpoint does. */
const grantOf = contract<Grant>("test.sender-grant");
const exposing = defineModule({ name: "test-grant", replicaSafe: true, takes: [grants] }, (m) => [
	m.provide(grantOf).by(async (c) => {
		const found = (await c.collect(grants)).find((g) => g.grantType === grantType);
		if (!found) throw new Error("no jwt-bearer grant");
		return found;
	}),
]);

interface Options {
	/** The binding kinds composed, and what else a test composes. */
	readonly kinds?: readonly Module[];
	readonly perSigner?: boolean;
	/** Whether keys are contributed for the issuer. */
	readonly contributes?: boolean;
}

async function serve(
	issuers: readonly Record<string, unknown>[],
	{ kinds = [dpop, mtls], perSigner = true, contributes = true }: Options = {},
) {
	const asked = { keys: 0, linked: 0, saved: 0 };
	const { log, lines } = recordingLog();
	const answers: Record<string, readonly KeyObject[]> = {
		"device-1": [first.publicKey, second.publicKey],
		"device-2": [other.publicKey],
		[await thumbOf(first.publicKey)]: [first.publicKey, second.publicKey],
	};
	const fakes = defineModule({ name: "fakes", replicaSafe: false, takes: [] }, (m) => [
		m.provide(tokenEndpointLocation).by(() => ({ url: `${issuer}/oauth/token` })),
		m.provide(spentAssertions).by(() => {
			const { records } = memoryRecords<true>(() => now, { shards: 1, perShard: 1 });
			return {
				save: (name: string, lifetimeMs: number) => {
					asked.saved++;
					return records.create(name, true, lifetimeMs);
				},
			};
		}),
		m.contribute(linkedSubjects).by(() => ({
			declaredBy: "fakes",
			subjectOf: async (_: string, sub: string) => {
				asked.linked++;
				return { kind: "subject", subject: `user-of-${sub}` };
			},
		})),
		...(contributes
			? [
					m.contribute(signerKeys).by(
						(): SignerKeys => ({
							issuer: devices,
							...(perSigner ? { perSigner: true } : {}),
							keysOf: async ({ subject }) => {
								asked.keys++;
								const keys = answers[subject];
								if (keys === undefined) return { kind: "none" };
								return {
									kind: "keys",
									keys: await Promise.all(
										keys.map(async (k, i) => ({ ...(await exportJWK(k)), kid: `k${i}` })),
									),
									algorithms: ["EdDSA"],
								};
							},
						}),
					),
				]
			: []),
	]);
	const allowed = allowancesFor({
		grants: [grantType],
		scopes: ["read"],
		"default-scopes": ["read"],
	});
	const app = await assemble({
		modules: [
			fakes,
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
			senderBindingModule,
			...kinds,
			jwtBearer,
			exposing,
		],
		config: {
			...kernelConfig(),
			...httpConfig({ "public-origin": issuer }),
			...issuerConfig({ url: issuer }),
			...clientsConfig(["app", "phones"].map((id) => publicClient({ id, sections: allowed }))),
			"jwt-bearer": { issuers },
		},
		runtime: { ...quietRuntime({ clock: { now: () => now } }), log },
	});
	const found = app.get(grantOf);
	const phones = await (await app.get(clients)).find("phones");
	return {
		asked,
		lines,
		/** A request naming no client, as the endpoint runs one: identified first, its binding read after. */
		clientless: async (assertion: string, binding?: GrantInput["binding"]) => {
			if (!phones) throw new Error("no client");
			const params = { grant_type: grantType, assertion };
			const { request, param, value } = grantInput(app.get(tokens), found, phones, params);
			const told = await found.identify?.({ request, param, value });
			if (told?.kind !== "client") return told;
			const given = { identified: told.identified, ...(binding ? { binding } : {}) };
			return app.get(grantCalls).call(grantType, told.client, params, given);
		},
		grant: (
			assertion: string,
			binding?: GrantInput["binding"],
			more: Record<string, string> = {},
		) =>
			app
				.get(grantCalls)
				.call(
					grantType,
					"app",
					{ grant_type: grantType, assertion, ...more },
					binding ? { binding } : {},
				),
	};
}

const sign = (key: KeyObject, claims: Record<string, unknown> = {}) =>
	new SignJWT({
		iss: devices,
		sub: "device-1",
		aud: issuer,
		iat: now / 1000,
		exp: now / 1000 + 120,
		jti: `j-${Math.random()}`,
		...claims,
	})
		.setProtectedHeader({ alg: "EdDSA", kid: "k0" })
		.sign(key);
const proving = async (k: KeyObject): Promise<GrantInput["binding"]> => ({
	member: "jkt",
	confirmation: await thumbOf(k),
	tokenType: "DPoP",
});
const said = (o: GrantOutcome | undefined | { readonly kind: string }) =>
	o?.kind === "error" && "error" in o ? `${o.error}: ${o.description}` : o?.kind;
const unproved = "invalid_grant: the request does not prove a key of the assertion's signer";
const refusals = (...given: Parameters<typeof serve>) =>
	serve(...given).then(
		() => "booted",
		(e: { refusals?: readonly { where: string; reason: string }[] }) => e.refusals,
	);

describe("an entry whose assertions are taken only from a request proving the signer's key", () => {
	it("issues to a request proving a key of the assertion's signer, the one that signed or another of its", async () => {
		const s = await serve([required]);
		for (const key of [first, second]) {
			const outcome = await s.grant(await sign(first.privateKey), await proving(key.publicKey));
			expect(said(outcome)).toBe("issued");
		}
	});

	it("refuses a request proving no key, another device's, or by a kind that proves none, using nothing up", async () => {
		const s = await serve([required]);
		const assertion = await sign(first.privateKey);
		const confirmation = await thumbOf(first.publicKey);
		const certificate = { member: "x5t#S256", confirmation, tokenType: "Bearer" };
		for (const binding of [undefined, await proving(other.publicKey), certificate])
			expect(said(await s.grant(assertion, binding))).toBe(unproved);
		expect(s.asked.saved).toBe(0);
		expect(s.asked.linked).toBe(0);
		// The assertion is as good as it was for the one who holds the key.
		expect(said(await s.grant(assertion, await proving(first.publicKey)))).toBe("issued");
	});

	it("tells an assertion that does not verify as any other, whatever the request proves", async () => {
		const s = await serve([required]);
		const forged = await sign(other.privateKey);
		for (const binding of [undefined, await proving(other.publicKey)])
			expect(said(await s.grant(forged, binding))).toBe("invalid_grant: untrusted signer");
	});

	it("asks the signer's keys once for a grant", async () => {
		const s = await serve([required]);
		await s.grant(await sign(first.privateKey), await proving(first.publicKey));
		expect(s.asked.keys).toBe(1);
	});

	it("holds a request naming no client to it too, its keys asked once and the assertion left usable", async () => {
		const s = await serve([{ ...required, client: "phones" }]);
		const assertion = await sign(first.privateKey);
		for (const binding of [undefined, await proving(other.publicKey)])
			expect(said(await s.clientless(assertion, binding))).toBe(unproved);
		expect(s.asked.saved).toBe(0);
		const before = s.asked.keys;
		expect(said(await s.clientless(assertion, await proving(first.publicKey)))).toBe("issued");
		expect(s.asked.keys).toBe(before + 1);
	});

	it("takes the key its subject names alone, where a signer's subject is its key's thumbprint", async () => {
		const sub = await thumbOf(first.publicKey);
		const named = { issuer: devices, subject: "as-is", "subject-is-key-thumbprint": true };
		const written = [second, first].map((k) => ({
			kid: "k0",
			alg: "EdDSA",
			"public-key": pem(k.publicKey),
		}));
		for (const [entry, contributes] of [
			[named, true],
			[{ ...named, keys: written }, false],
		] as const) {
			const s = await serve([{ ...entry, "sender-proves-signer-key": true }], {
				contributes,
				perSigner: false,
			});
			const assertion = await sign(first.privateKey, { sub });
			expect(said(await s.grant(assertion, await proving(second.publicKey)))).toBe(unproved);
			expect(said(await s.grant(assertion, await proving(first.publicKey)))).toBe("issued");
		}
	});

	it("holds a self-issued signer to the key its name is the thumbprint of", async () => {
		const own = { "subject-is-key-thumbprint": true, "self-issued-prefix": "device:" };
		const s = await serve([{ ...required, ...own }]);
		const name = `device:${await thumbOf(first.publicKey)}`;
		const assertion = await sign(first.privateKey, { iss: name, sub: name });
		for (const binding of [undefined, await proving(second.publicKey)])
			expect(said(await s.grant(assertion, binding))).toBe(unproved);
		expect(said(await s.grant(assertion, await proving(first.publicKey)))).toBe("issued");
	});

	it("uses up nothing in its issuer's ledger before the key is proved", async () => {
		const spent: string[] = [];
		const ledger = defineModule({ name: "ledger", replicaSafe: false, takes: [] }, (m) => [
			m.contribute(jtiLedgers).by(() => ({
				issuer: devices,
				spend: async ({ jti }) => {
					spent.push(jti);
					return "first";
				},
			})),
		]);
		const s = await serve([required], { kinds: [dpop, ledger] });
		const assertion = await sign(first.privateKey, { jti: "j-1" });
		expect(said(await s.grant(assertion))).toBe(unproved);
		expect(spent).toEqual([]);
		expect(said(await s.grant(assertion, await proving(first.publicKey)))).toBe("issued");
		expect(spent).toEqual(["j-1"]);
	});

	it("takes any sender for an entry that says so, telling at boot its place and at each token the client that proved no key of the signer", async () => {
		const s = await serve([linked]);
		const told = () =>
			s
				.lines()
				.filter(({ event }) => event.includes("sender"))
				.map(({ level, event, fields }) => [level, event, fields]);
		const boot = ["warn", "jwt-bearer.any_sender", { key: "jwt-bearer.issuers.0" }];
		const token = [
			"warn",
			"jwt-bearer.sender_unproved",
			{ key: "jwt-bearer.issuers.0", client: "app" },
		];
		expect(told()).toEqual([boot]);
		const proven = await s.grant(await sign(first.privateKey), await proving(first.publicKey));
		expect(said(proven)).toBe("issued");
		expect(told()).toEqual([boot]);
		expect(said(await s.grant(await sign(first.privateKey)))).toBe("issued");
		const bound = await s.grant(await sign(first.privateKey), await proving(other.publicKey));
		expect(said(bound)).toBe("issued");
		// A certificate's binding proves no key, whatever it confirms: refused were the key asked.
		const confirmation = await thumbOf(first.publicKey);
		const certificate = { member: "x5t#S256", confirmation, tokenType: "Bearer" };
		expect(said(await s.grant(await sign(first.privateKey), certificate))).toBe("issued");
		expect(told()).toEqual([boot, token, token, token]);
		// A refusal issues nothing, and tells nothing of its sender.
		await s.grant(await sign(other.privateKey));
		const past = await s.grant(await sign(first.privateKey), undefined, { scope: "admin" });
		expect(said(past)).toMatch(/^invalid_scope/);
		expect(told()).toHaveLength(4);
	});

	it("warns of no entry that asks for it, nor of one whose keys are the issuer's whole", async () => {
		const keys = [{ alg: "EdDSA", "public-key": pem(first.publicKey) }];
		const whole = { issuer: "https://idp.example", subject: "as-is", "accept-any-subject": true };
		for (const s of [
			await serve([required, { ...whole, keys }]),
			await serve([{ ...linked, keys }], { contributes: false }),
			await serve([linked], { perSigner: false }),
			// A confidential client presents an ID-JAG, by that profile's rules.
			await serve([{ issuer: devices, subject: "as-is", profile: "id-jag" }]),
		])
			expect(s.lines().filter(({ event }) => event.includes("sender"))).toEqual([]);
	});

	it("reads no binding kind for entries whose keys are never their signers' own", async () => {
		const keys = [{ alg: "EdDSA", "public-key": pem(first.publicKey) }];
		expect(await refusals([{ ...linked, keys }], { contributes: false, kinds: [] })).toBe("booted");
	});

	it("refuses boot where the signers' keys are not each their own, by place", async () => {
		const at = "jwt-bearer.issuers.0.sender-proves-signer-key";
		const whole = { where: at, reason: "its keys are not told to be each signer's own" };
		const keys = [{ alg: "EdDSA", "public-key": pem(first.publicKey) }];
		expect(await refusals([required], { perSigner: false })).toEqual([whole]);
		expect(await refusals([{ ...required, keys }], { contributes: false })).toEqual([whole]);
		const set = { ...required, "jwks-uri": `${devices}/jwks` };
		expect(await refusals([set], { contributes: false })).toEqual([whole]);
	});

	it("refuses boot where an entry whose signers' keys are their own does not say, by place, whatever proves a key", async () => {
		const unsaid = (at: number) => ({
			where: `jwt-bearer.issuers.${at}.sender-proves-signer-key`,
			reason:
				"required, its keys being each signer's own: true takes an assertion only from a request proving a key of its signer, false from any",
		});
		for (const kinds of [[dpop], [mtls], []])
			expect(await refusals([unwritten], { kinds })).toEqual([unsaid(0)]);
		const named = { issuer: devices, subject: "as-is", "subject-is-key-thumbprint": true };
		const keys = [{ alg: "EdDSA", "public-key": pem(first.publicKey) }];
		const whole = { issuer: "https://idp.example", subject: "as-is", "accept-any-subject": true };
		expect(await refusals([named], { perSigner: false })).toEqual([unsaid(0)]);
		expect(await refusals([{ issuer: devices, subject: "as-is" }])).toEqual([unsaid(0)]);
		expect(
			await refusals(
				[
					{ ...whole, keys },
					{ ...named, keys },
				],
				{ contributes: false },
			),
		).toEqual([unsaid(1)]);
	});

	it("tells every entry refused at once, each at its place and for its own reason", async () => {
		const keys = [{ alg: "EdDSA", "public-key": pem(first.publicKey) }];
		const named = (issuer: string) => ({
			issuer,
			subject: "as-is",
			"subject-is-key-thumbprint": true,
			keys,
		});
		const asking = { "sender-proves-signer-key": true };
		const upstream = { issuer: "https://idp.example", subject: "linked", upstream: "idp" };
		const told = await refusals(
			[
				unwritten,
				named("https://a.example"),
				{ ...upstream, keys, ...asking },
				{ ...named("https://b.example"), ...asking },
			],
			{ kinds: [mtls] },
		);
		const where = (at: number) => `jwt-bearer.issuers.${at}.sender-proves-signer-key`;
		expect(told).toEqual([
			{ where: where(0), reason: expect.stringMatching(/^required, /) },
			{ where: where(1), reason: expect.stringMatching(/^required, /) },
			{ where: where(2), reason: "its keys are not told to be each signer's own" },
			{ where: where(3), reason: "no binding kind composed proves a key, as dpop's does" },
		]);
	});

	it("warns of each entry taking any sender at its own place, and of none that says so needlessly", async () => {
		const keys = [{ alg: "EdDSA", "public-key": pem(first.publicKey) }];
		const any = { "sender-proves-signer-key": false };
		const upstream = { issuer: "https://idp.example", subject: "linked", upstream: "idp" };
		const named = { issuer: "https://a.example", subject: "as-is", keys, ...any };
		const warned = async (...given: Parameters<typeof serve>) =>
			(await serve(...given))
				.lines()
				.filter(({ event }) => event === "jwt-bearer.any_sender")
				.map(({ fields }) => fields);
		expect(
			await warned([
				linked,
				{ ...upstream, keys, ...any },
				{ ...named, "subject-is-key-thumbprint": true },
			]),
		).toEqual([{ key: "jwt-bearer.issuers.0" }, { key: "jwt-bearer.issuers.2" }]);
		const jag = { issuer: devices, subject: "as-is", profile: "id-jag", ...any };
		expect(await warned([jag])).toEqual([]);
	});

	it("asks an entry to say nothing where its signers' keys are not their own, nor an ID-JAG's", async () => {
		const keys = [{ alg: "EdDSA", "public-key": pem(first.publicKey) }];
		expect(await refusals([{ ...unwritten, keys }], { contributes: false })).toBe("booted");
		expect(await refusals([unwritten], { perSigner: false })).toBe("booted");
		const set = { ...unwritten, "jwks-uri": `${devices}/jwks` };
		expect(await refusals([set], { contributes: false })).toBe("booted");
		const jag = { issuer: devices, subject: "as-is", profile: "id-jag" };
		expect(await refusals([jag])).toBe("booted");
	});

	it("refuses boot where no composed kind proves a key, at each entry that asks for one", async () => {
		expect(await refusals([required], { kinds: [mtls] })).toEqual([
			{
				where: "jwt-bearer.issuers.0.sender-proves-signer-key",
				reason: "no binding kind composed proves a key, as dpop's does",
			},
		]);
		expect(await refusals([linked], { kinds: [] })).toBe("booted");
	});
});
