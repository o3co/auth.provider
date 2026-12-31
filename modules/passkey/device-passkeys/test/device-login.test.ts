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
	type Contract,
	contract,
	defineModule,
	isUnavailable,
	kernelConfig,
	Unavailable,
} from "@mod/kernel";
import { quietRuntime, recordingLog } from "@mod/kernel/testing";
import { passkeyHolding, passkeys, registrations } from "@mod/passkeys";
import { type Binding, type SenderBindings, senderBinding } from "@mod/sender-binding";
import { subjectRevocation } from "@mod/subject-revocation";
import { type PasskeyEvidence, passkeyEvidence } from "@mod/webauthn-login";
import { describe, expect, it } from "vitest";
import { deviceProofType, secondFactorHolding } from "../src/contract.ts";
import devicePasskeys from "../src/module.ts";

const phones = "https://phones.example";
const tablets = "https://tablets.example";
const challenge = "c".repeat(43);
const client = { id: "app" } as Client;
const binding: Binding = { member: "jkt", confirmation: "device-key", tokenType: "DPoP" };
/** Of a kind that proves no key, though its confirmation reads the same. */
const certificate: Binding = { ...binding, member: "x5t#S256", tokenType: "Bearer" };
const now = 1_800_000_000_000;
const digest = (entry: string, signer: string) =>
	createHash("sha256")
		.update(JSON.stringify([entry, signer]))
		.digest("base64url");
const registeredBy = (entry: string, signer: string) => ({
	by: "device-passkeys",
	id: digest(entry, signer),
});
const registrar = registeredBy(phones, "phone-1");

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
	// The key the proof is signed with, by its thumbprint.
	const state = { answer: proved as SignerProof | "unavailable", key: "device-key" };
	const held: string[] = [];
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
					if (ask.holds && !ask.holds(state.key)) return { kind: "invalid", reason: "untrusted" };
					return state.answer;
				},
			})),
			m.provide(senderBinding).by(
				() =>
					({
						provesKeys: () => given.provesKeys ?? true,
						provesKey: (of, thumbprint) => of?.member === "jkt" && of.confirmation === thumbprint,
					}) as Partial<SenderBindings> as SenderBindings,
			),
			// What the registration routes take, which no login asks.
			...[passkeyHolding, passkeys, registrations, subjectRevocation].map((unasked) =>
				m.provide(unasked as Contract<unknown>).by(() => ({})),
			),
			m.provide(contributed).by(async (c) => ({
				evidence: await c.collect(passkeyEvidence),
				types: await c.collect(signerProofTypes),
			})),
			...(given.readings ?? ["one"]).map((declaredBy) =>
				m.contribute(secondFactorHolding).by(() => ({
					declaredBy,
					held: async (subject) => {
						held.push(subject);
						return true;
					},
				})),
			),
		],
	);
	const app = await assemble({
		modules: [recorded.module, standIns, devicePasskeys],
		config: { ...kernelConfig(), "device-passkeys": { issuers: [tablets, phones], ...section } },
		runtime: quietRuntime({ log, clock: { now: () => now } }),
	});
	const { evidence, types } = app.get(contributed);
	const judge = (
		proof: unknown = "a.b.c",
		over: Partial<Asserted> = {},
		request: Request = { client, binding },
	) => (evidence[0] as PasskeyEvidence).judge(proof, { ...asserted, ...over }, request);
	return { state, asked, held, lines: lines(), events: recorded.events, evidence, types, judge };
}

const loggedIn = (result: string, entry = phones) => ({
	kind: "device_passkey.login",
	at: now,
	subject: "alice",
	attributes: { client: "app", entry, result },
});
const refusedFor = (reason: string) => ({
	kind: "device_passkey.login.refused",
	at: now,
	attributes: { client: "app", reason },
});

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
		expect(s.events).toStrictEqual([loggedIn("bound")]);
	});

	it("adds hwk for whichever device and issuer both keys name", async () => {
		const s = await serve();
		s.state.answer = { ...proved, entry: tablets, signer: "tablet-9" };
		expect(await s.judge()).toEqual({ kind: "none" });
		const own = { registrar: registeredBy(tablets, "tablet-9") };
		expect(await s.judge("a.b.c", own)).toEqual({ kind: "adds", amr: ["hwk"] });
		expect(s.events).toStrictEqual([loggedIn("not_bound", tablets), loggedIn("bound", tablets)]);
	});

	it("is verified as a device proof, for the section's issuers and lifetime", async () => {
		const s = await serve({ "proof-lifetime": "2m" });
		await s.judge();
		expect(s.asked).toEqual([
			{
				proof: "a.b.c",
				ask: {
					typ: deviceProofType,
					entries: [tablets, phones],
					maxLifetimeMs: 120_000,
					holds: expect.any(Function),
				},
			},
		]);
	});

	it("is refused where another key than the one the request proves signs it", async () => {
		const s = await serve();
		s.state.key = "another-key";
		expect(await s.judge()).toEqual({ kind: "refused" });
		expect(s.events).toStrictEqual([refusedFor("untrusted_device")]);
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
			{ registrar: registeredBy(phones, "phone-2") },
			{},
			"not_bound",
		],
		[
			"registered on a device of the same name of another issuer",
			{ registrar: registeredBy(tablets, "phone-1") },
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
		expect(s.events).toStrictEqual([loggedIn(result)]);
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
		expect(s.events).toStrictEqual([refusedFor("another_use")]);
	});

	it("is refused where its signer is not trusted, telling jwt-bearer's reason to no one", async () => {
		const s = await serve();
		s.state.answer = { kind: "invalid", reason: "unknown subject" };
		expect(await s.judge()).toEqual({ kind: "refused" });
		expect(s.events).toStrictEqual([refusedFor("untrusted_device")]);
	});

	it("is refused where its device is another subject's", async () => {
		const s = await serve();
		s.state.answer = { ...proved, subject: "bob" };
		expect(await s.judge()).toEqual({ kind: "refused" });
		expect(s.events).toStrictEqual([refusedFor("another_subject")]);
	});

	it.each<[string, Request]>([
		["none", { client }],
		["a certificate", { client, binding: certificate }],
	])(
		"is refused, its keys never asked for, where the request's binding is %s",
		async (_, request) => {
			const s = await serve();
			s.state.answer = "unavailable";
			expect(await s.judge("a.b.c", {}, request)).toEqual({ kind: "refused" });
			expect(s.asked).toEqual([]);
			expect(s.events).toStrictEqual([refusedFor("unbound")]);
		},
	);

	it("is refused, its keys never asked for, where it is no string or longer than 8192 characters", async () => {
		const s = await serve();
		for (const proof of [null, 7, {}, ["a.b.c"], "a".repeat(8193)]) {
			expect(await s.judge(proof)).toEqual({ kind: "refused" });
		}
		expect(s.asked).toEqual([]);
		expect(s.events).toStrictEqual(Array(5).fill(refusedFor("malformed")));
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
	it("takes a passkey used without user verification where it says so, and that alone, and warns at every start", async () => {
		for (let start = 0; start < 2; start++) {
			const s = await serve({ "hwk-requires-user-verification": false });
			const unverified = { userVerified: false };
			expect(await s.judge("a.b.c", unverified)).toEqual({ kind: "adds", amr: ["hwk"] });
			const elsewhere = { ...unverified, registrar: registeredBy(phones, "phone-2") };
			expect(await s.judge("a.b.c", elsewhere)).toEqual({ kind: "none" });
			s.state.answer = { ...proved, hardware: false };
			expect(await s.judge("a.b.c", unverified)).toEqual({ kind: "none" });
			expect(s.lines).toEqual([
				{
					level: "warn",
					event: "device-passkeys.user_verification_not_required",
					fields: { reason: "hwk is added to a login whose passkey did not verify its user" },
				},
			]);
		}
		expect((await serve()).lines).toEqual([]);
	});

	it("refuses boot with every reason at once: each issuer whose signers cannot prove, by its place alone, no binding that proves a key, and two that tell who holds a second factor", async () => {
		const reason = "its subject is not linked";
		const served = serve(
			{ issuers: ["https://one.example", phones, "https://two.example"] },
			{ provesKeys: false, readings: ["one", "two"] },
		);
		expect(await refusalsOf(served)).toEqual([
			{ where: "device-passkeys.issuers.0", reason },
			{ where: "device-passkeys.issuers.2", reason },
			{
				where: "device-passkeys",
				reason: "a device proof needs a sender binding that proves a key: compose dpop",
			},
			{
				where: "device-passkeys.second-factors",
				reason: "more than one reading tells who holds a second factor, by: one, two",
			},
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
		expect(await refusalsOf(serve({}, { provesKeys: false }))).toEqual([
			expect.objectContaining({ where: "device-passkeys" }),
		]);
	});

	const unread =
		"no reading tells who holds a second factor: compose device-passkeys-mfa beside mfa, or write none where the app keeps no second factors";
	const twice = "more than one reading tells who holds a second factor, by: mfa, other";
	const contrary =
		"the section says the app keeps no second factors, yet a contributed reading tells who holds one, by: mfa";
	it.each<[string, Record<string, unknown>, readonly string[], string]>([
		["no reading tells who holds one", {}, [], unread],
		["none does, with gated written", { "second-factors": "gated" }, [], unread],
		["two do", {}, ["mfa", "other"], twice],
		["one does though the section says none", { "second-factors": "none" }, ["mfa"], contrary],
	])("refuses boot on second factors where %s", async (_, section, readings, reason) => {
		expect(await refusalsOf(serve(section, { readings }))).toEqual([
			{ where: "device-passkeys.second-factors", reason },
		]);
	});

	it("takes a section that says no second factors are kept, and warns at every start", async () => {
		for (let start = 0; start < 2; start++) {
			const s = await serve({ "second-factors": "none" }, { readings: [] });
			expect(s.lines).toEqual([
				{
					level: "warn",
					event: "device-passkeys.second_factors_unread",
					fields: { reason: "nothing composed tells whether a subject holds a second factor" },
				},
			]);
		}
	});

	it("asks who holds a second factor of no login", async () => {
		const s = await serve();
		expect(await s.judge()).toEqual({ kind: "adds", amr: ["hwk"] });
		expect(s.held).toEqual([]);
	});
});
