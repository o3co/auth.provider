import { createHash } from "node:crypto";
import { auditStandIn } from "@mod/audit/testing";
import type { Client } from "@mod/clients";
import {
	type SignerProof,
	type SignerProofs,
	signerProofs,
	signerProofTypes,
} from "@mod/jwt-bearer";
import {
	assemble,
	BootRefused,
	contract,
	defineModule,
	isUnavailable,
	kernelConfig,
	Unavailable,
} from "@mod/kernel";
import { quietRuntime, recordingLog } from "@mod/kernel/testing";
import { type Binding, type SenderBindings, senderBinding } from "@mod/sender-binding";
import { type PasskeyEvidence, passkeyEvidence } from "@mod/webauthn-login";
import { describe, expect, it } from "vitest";
import { deviceProofType, secondFactorHolding } from "../src/contract.ts";
import devicePasskeys from "../src/module.ts";

const phones = "https://phones.example";
const tablets = "https://tablets.example";
const challenge = "c".repeat(43);
const client = { id: "app" } as Client;
const binding: Binding = { member: "jkt", confirmation: "device-key", tokenType: "DPoP" };
const digest = (entry: string, signer: string) =>
	createHash("sha256")
		.update(JSON.stringify([entry, signer]))
		.digest("base64url");
const registrar = { by: "device-passkeys", id: digest(phones, "phone-1") };

type Asserted = Parameters<PasskeyEvidence["judge"]>[1];
type Request = Parameters<PasskeyEvidence["judge"]>[2];
const asserted: Asserted = { subject: "alice", challenge, userVerified: true, registrar };
const claims = { purpose: "login", challenge, client_id: "app" };
const proved = {
	kind: "proved",
	entry: phones,
	signer: "phone-1",
	subject: "alice",
	hardware: true,
	claims,
} as const satisfies SignerProof;

interface Contributed {
	readonly evidence: readonly PasskeyEvidence[];
	readonly types: readonly { readonly typ: string }[];
}
const contributed = contract<Contributed>("test.contributed");

async function serve(
	section: Record<string, unknown> = {},
	given: { readonly provesKeys?: boolean; readonly readings?: readonly string[] } = {},
) {
	const state = { answer: proved as SignerProof | "unavailable" };
	const asked: { proof: string; ask: Parameters<SignerProofs["verify"]>[1] }[] = [];
	const { log, lines } = recordingLog();
	const recorded = auditStandIn();
	const standIns = defineModule(
		{ name: "stand-ins", replicaSafe: false, takes: [passkeyEvidence, signerProofTypes] },
		(m) => [
			m.provide(signerProofs).by(() => ({
				proving: (entry) =>
					entry === phones || entry === tablets
						? { kind: "proving" }
						: { kind: "refused", reason: "its subject is not linked" },
				verify: async (proof, ask) => {
					asked.push({ proof, ask });
					if (state.answer === "unavailable") throw new Unavailable("jwt-bearer");
					return state.answer;
				},
			})),
			m.provide(senderBinding).by(
				() =>
					({
						provesKeys: () => given.provesKeys ?? true,
						provesKey: (of, thumbprint) => of?.confirmation === thumbprint,
					}) as Partial<SenderBindings> as SenderBindings,
			),
			m.provide(contributed).by(async (c) => ({
				evidence: await c.collect(passkeyEvidence),
				types: await c.collect(signerProofTypes),
			})),
			...(given.readings ?? []).map((declaredBy) =>
				m.contribute(secondFactorHolding).by(() => ({ declaredBy, held: async () => false })),
			),
		],
	);
	const app = await assemble({
		modules: [recorded.module, standIns, devicePasskeys],
		config: { ...kernelConfig(), "device-passkeys": { issuers: [tablets, phones], ...section } },
		runtime: quietRuntime({ log }),
	});
	const { evidence, types } = app.get(contributed);
	const judge = (
		proof: unknown = "a.b.c",
		over: Partial<Asserted> = {},
		request: Request = { client, binding },
	) => (evidence[0] as PasskeyEvidence).judge(proof, { ...asserted, ...over }, request);
	const warned = lines().map(({ event }) => event);
	return { state, asked, warned, events: recorded.events, evidence, types, judge };
}

const loggedIn = (result: string, entry = phones) => [
	expect.objectContaining({
		kind: "device_passkey.login",
		subject: "alice",
		attributes: { client: "app", entry, result },
	}),
];
const refusedFor = (reason: string) => [
	expect.objectContaining({
		kind: "device_passkey.login.refused",
		attributes: { client: "app", reason },
	}),
];

describe("a device proof beside a passkey login", () => {
	it("is one member of the grant that may add hwk, its type declared as no assertion's", async () => {
		const s = await serve();
		expect(s.evidence.map(({ member, adds }) => ({ member, adds }))).toEqual([
			{ member: "device_proof", adds: ["hwk"] },
		]);
		expect(s.types).toEqual([{ typ: "device-passkey+jwt" }]);
		expect(deviceProofType).toBe("device-passkey+jwt");
	});

	it("adds hwk for a passkey registered on the device, a key in hardware and a verified user", async () => {
		const s = await serve();
		expect(await s.judge()).toEqual({ kind: "adds", amr: ["hwk"] });
		expect(s.events).toEqual(loggedIn("bound"));
	});

	it("is verified for the section's issuers and lifetime, the client, and the key the request proves alone", async () => {
		const s = await serve({ "proof-lifetime": "2m" });
		await s.judge();
		expect(s.asked).toEqual([
			{
				proof: "a.b.c",
				ask: {
					typ: deviceProofType,
					entries: [tablets, phones],
					maxLifetimeMs: 120_000,
					client: "app",
					holds: expect.any(Function),
				},
			},
		]);
		const holds = s.asked[0]?.ask.holds;
		expect(holds?.("device-key")).toBe(true);
		expect(holds?.("another-key")).toBe(false);
	});

	it("lives a minute at most where the section does not say", async () => {
		const s = await serve();
		await s.judge();
		expect(s.asked[0]?.ask.maxLifetimeMs).toBe(60_000);
	});

	it.each<[string, Partial<Asserted>, { readonly hardware?: boolean }, string]>([
		["registered through no one", { registrar: undefined as never }, {}, "not_bound"],
		[
			"registered on another device",
			{ registrar: { ...registrar, id: digest(phones, "phone-2") } },
			{},
			"not_bound",
		],
		[
			"registered on a device of the same name of another issuer",
			{ registrar: { ...registrar, id: digest(tablets, "phone-1") } },
			{},
			"not_bound",
		],
		[
			"registered through another module under the same id",
			{ registrar: { ...registrar, by: "another" } },
			{},
			"not_bound",
		],
		["whose key is not said to be in hardware", {}, { hardware: false }, "not_hardware"],
		["used with no user verification", { userVerified: false }, {}, "not_verified"],
	])("adds nothing for a passkey %s, and refuses nothing", async (_, over, of, result) => {
		const s = await serve();
		s.state.answer = { ...proved, ...of };
		expect(await s.judge("a.b.c", over)).toEqual({ kind: "none" });
		expect(s.events).toEqual(loggedIn(result));
	});

	it.each<[string, Record<string, unknown>]>([
		["another purpose", { purpose: "registration" }],
		["no purpose", { purpose: undefined }],
		["another challenge", { challenge: "d".repeat(43) }],
		["no challenge", { challenge: undefined }],
		["another client", { client_id: "other" }],
		["no client", { client_id: undefined }],
	])("is refused where it names %s", async (_, other) => {
		const s = await serve();
		s.state.answer = { ...proved, claims: { ...claims, ...other } };
		expect(await s.judge()).toEqual({ kind: "refused" });
		expect(s.events).toEqual(refusedFor("another_use"));
	});

	it("is refused where its signer is not trusted, telling jwt-bearer's reason to no one", async () => {
		const s = await serve();
		s.state.answer = { kind: "invalid", reason: "unknown subject" };
		expect(await s.judge()).toEqual({ kind: "refused" });
		expect(s.events).toEqual(refusedFor("untrusted_device"));
	});

	it("is refused where its device is another subject's", async () => {
		const s = await serve();
		s.state.answer = { ...proved, subject: "bob" };
		expect(await s.judge()).toEqual({ kind: "refused" });
		expect(s.events).toEqual(refusedFor("another_subject"));
	});

	it("is refused, its keys never asked for, where the request proves no key", async () => {
		const s = await serve();
		expect(await s.judge("a.b.c", {}, { client })).toEqual({ kind: "refused" });
		expect(s.asked).toEqual([]);
		expect(s.events).toEqual(refusedFor("unbound"));
	});

	it("is refused, its keys never asked for, where it is no string or longer than 8192 characters", async () => {
		const s = await serve();
		for (const proof of [null, 7, {}, ["a.b.c"], "a".repeat(8193)]) {
			expect(await s.judge(proof)).toEqual({ kind: "refused" });
		}
		expect(s.asked).toEqual([]);
		expect(s.events).toEqual(Array(5).fill(refusedFor("malformed")[0]));
		expect(await s.judge("a".repeat(8192))).toEqual({ kind: "adds", amr: ["hwk"] });
	});

	it("is unavailable, never a login without it, where the device cannot be told", async () => {
		const s = await serve();
		s.state.answer = "unavailable";
		await expect(s.judge()).rejects.toSatisfy(isUnavailable);
		expect(s.events).toEqual([]);
	});
});

/** What boot refuses, each place with its reason. */
const refusalsOf = async (served: Promise<unknown>) => {
	const refused = await served.then(
		() => undefined,
		(error: unknown) => error,
	);
	expect(refused).toBeInstanceOf(BootRefused);
	return (refused as BootRefused).refusals;
};

describe("the section", () => {
	it("takes a passkey used without user verification where it says so, and warns at every start", async () => {
		const s = await serve({ "hwk-requires-user-verification": false });
		expect(await s.judge("a.b.c", { userVerified: false })).toEqual({ kind: "adds", amr: ["hwk"] });
		expect(s.warned).toContain("device-passkeys.user_verification_not_required");
		expect((await serve()).warned).toEqual([]);
	});

	it("refuses boot on each issuer whose signers cannot prove, at its place, never by its value", async () => {
		expect(await refusalsOf(serve({ issuers: [phones, "https://written.example"] }))).toEqual([
			{ where: "device-passkeys.issuers.1", reason: "its subject is not linked" },
		]);
	});

	it.each<[string, Record<string, unknown>]>([
		["issuers", { issuers: [] }],
		["issuers", { issuers: undefined }],
		["proof-lifetime", { "proof-lifetime": "9s" }],
		["proof-lifetime", { "proof-lifetime": "301s" }],
	])("refuses boot on %s out of its range", async (key, section) => {
		const [first] = await refusalsOf(serve(section));
		expect(first?.where).toBe(`device-passkeys.${key}`);
	});

	it("refuses boot where no binding proves a key", async () => {
		const [first, ...rest] = await refusalsOf(serve({}, { provesKeys: false }));
		expect(first).toEqual({
			where: "device-passkeys",
			reason: "a device proof needs a sender binding that proves a key: compose dpop",
		});
		expect(rest).toEqual([]);
	});

	it("refuses boot where two modules tell who holds a second factor, naming both", async () => {
		await serve({}, { readings: ["one"] });
		const [first] = await refusalsOf(serve({}, { readings: ["one", "two"] }));
		expect(first?.reason).toBe("more than one module tells who holds a second factor: one, two");
	});
});
