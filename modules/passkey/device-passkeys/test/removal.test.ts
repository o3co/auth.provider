import { registrations } from "@mod/passkeys";
import { type RequestOptions, softwareAuthenticator } from "@mod/webauthn/testing";
import { describe, expect, it } from "vitest";
import {
	answered,
	asserted,
	digest,
	page,
	phones,
	registered,
	type Served,
	serve,
	signed,
	unproved,
} from "./serving.ts";

type Assertion = Awaited<ReturnType<typeof asserted>>;
type By = { signer?: string; subject?: string; claims?: Record<string, unknown> };

/** Asks a device to remove the passkey asserted. */
const remove = (
	s: Served,
	{ assertion, challenge }: Assertion,
	{ signer, subject, claims }: By = {},
) =>
	s.send("removal", {
		device_proof: signed({ purpose: "removal", challenge, ...claims }, signer, subject),
		assertion,
	});

/** What the removal route recorded, refusals and all. */
const recorded = (s: Served) =>
	s.events
		.filter(({ kind }) => kind.startsWith("device_passkey.removal") || kind.endsWith(".removed"))
		.map(({ kind, subject, attributes }) => ({ kind, subject, attributes }));
const source = "198.51.100.1";
const refusedFor = (reason: string, subject?: string) => ({
	kind: "device_passkey.removal.refused",
	subject,
	attributes: { reason, source },
});

describe("a passkey removed from a device", () => {
	it("is the one used and no other, whichever device it was registered on", async () => {
		const s = await serve();
		const first = await registered(s);
		const [firstId] = await s.listed();
		const beside = await asserted(s, first);
		const later = softwareAuthenticator();
		await s.verify(await s.options(beside.assertion, beside.challenge), later);
		const used = await asserted(s, later, "phone-2");
		const answer = await remove(s, used, { signer: "phone-2" });
		expect(answered(answer)).toEqual({ status: 200, body: {} });
		expect(answer.headers.get("cache-control")).toContain("no-store");
		expect(await s.listed()).toEqual([firstId]);
		expect(recorded(s)).toEqual([
			{
				kind: "device_passkey.removed",
				subject: "alice",
				attributes: { entry: phones, device: digest("phone-2"), source },
			},
		]);
	});

	it("leaves the subject to register as at first where it was the last", async () => {
		const s = await serve();
		const used = await asserted(s, await registered(s), "phone-2");
		expect((await remove(s, used, { signer: "phone-2" })).status).toBe(200);
		const options = await s.options(undefined, undefined, "phone-2");
		expect(options.body.kind).toBe("creation");
		const kept = await s.verify(options, softwareAuthenticator(), { signer: "phone-2" });
		expect(kept.status).toBe(200);
		expect(await s.listed()).toHaveLength(1);
	});
});

describe("a removal from a device", () => {
	it("is refused where the assertion is spent, or its challenge was made for another device", async () => {
		const s = await serve();
		// Of no count, so that the challenge alone tells an assertion sent again.
		const holder = await registered(s, softwareAuthenticator({ countless: true }));
		expect(answered(await remove(s, await asserted(s, holder), { signer: "phone-2" }))).toEqual(
			unproved,
		);
		const spent = await asserted(s, holder);
		expect((await s.options(spent.assertion, spent.challenge)).status).toBe(200);
		expect(answered(await remove(s, spent))).toEqual(unproved);
		expect(recorded(s)).toEqual(Array(2).fill(refusedFor("passkey_refused", "alice")));
		expect(await s.listed()).toHaveLength(1);
	});

	it("is refused where the passkey asserted is another subject's, which keeps it", async () => {
		const s = await serve();
		await registered(s);
		const bobs = softwareAuthenticator();
		const first = await s.options(undefined, undefined, "phone-b", "bob");
		await s.verify(first, bobs, { signer: "phone-b", subject: "bob" });
		expect(answered(await remove(s, await asserted(s, bobs)))).toEqual(unproved);
		expect(recorded(s)).toEqual([refusedFor("another_subject", "alice")]);
		expect([await s.listed(), await s.listed("bob")]).toEqual([
			[expect.any(String)],
			[expect.any(String)],
		]);
	});

	it("is refused where the passkey did not verify its user", async () => {
		const s = await serve({}, { passkeys: { "user-verification": "discouraged" } });
		const holder = await registered(s);
		const given = (await s.options()).body.options as RequestOptions;
		const assertion = holder.get({ ...given, userVerification: "discouraged" }, page);
		expect(answered(await remove(s, { assertion, challenge: given.challenge }))).toEqual(unproved);
		expect(recorded(s)).toEqual([refusedFor("user_not_verified", "alice")]);
		expect(await s.listed()).toHaveLength(1);
	});

	it("is refused where the subject was revoked since the passkey was asked for", async () => {
		const s = await serve();
		const used = await asserted(s, await registered(s));
		s.advance(1000);
		await s.revoke();
		s.advance(1000);
		expect(answered(await remove(s, used))).toEqual(unproved);
		expect(recorded(s)).toEqual([refusedFor("revoked", "alice")]);
		expect(await s.listed()).toHaveLength(1);
	});

	it("goes on with a passkey asked for after a revocation", async () => {
		const s = await serve();
		const holder = await registered(s);
		s.advance(1000);
		await s.revoke();
		s.advance(1000);
		expect((await remove(s, await asserted(s, holder))).status).toBe(200);
		expect(await s.listed()).toEqual([]);
	});

	it.each<[string, Record<string, unknown>]>([
		["another use", { purpose: "registration-options" }],
		["another challenge", { challenge: "c".repeat(43) }],
		["no challenge", { challenge: undefined }],
	])("is refused where the proof names %s, the assertion left unspent", async (_, claims) => {
		const s = await serve();
		const used = await asserted(s, await registered(s));
		expect(answered(await remove(s, used, { claims }))).toEqual(unproved);
		expect(recorded(s)).toEqual([refusedFor("another_use")]);
		expect((await remove(s, used)).status).toBe(200);
	});

	it("takes a proof made for it alone: one for a removal registers nothing", async () => {
		const s = await serve();
		const { assertion, challenge } = await asserted(s, await registered(s));
		const device_proof = signed({ purpose: "removal", challenge });
		const answer = await s.send("registration/options", { device_proof, assertion });
		expect(answered(answer)).toEqual(unproved);
	});

	it("is refused where the device is not trusted", async () => {
		const s = await serve();
		const used = await asserted(s, await registered(s));
		s.state.trusted = false;
		expect(answered(await remove(s, used))).toEqual(unproved);
		expect(recorded(s)).toEqual([refusedFor("untrusted_device")]);
		expect(await s.listed()).toHaveLength(1);
	});

	it("is refused to a subject holding a second factor, the assertion left unspent", async () => {
		const s = await serve();
		const used = await asserted(s, await registered(s));
		s.state.factors.add("alice");
		const answer = await remove(s, used);
		expect(answered(answer)).toEqual({ status: 403, body: { error: "not_allowed" } });
		expect(recorded(s)).toEqual([refusedFor("second_factor_held", "alice")]);
		expect(await s.listed()).toHaveLength(1);
		s.state.factors.clear();
		expect((await remove(s, used)).status).toBe(200);
	});

	it("is refused where the passkey was ended elsewhere since it was asserted", async () => {
		const s = await serve();
		const used = await asserted(s, await registered(s));
		const [id] = await s.listed();
		let ended = false;
		s.store.beforeNext("batchAcross", "webauthn-store.credentials", async () => {
			ended = (await s.app.get(registrations).removed("alice", id as string)).removed;
		});
		expect(answered(await remove(s, used))).toEqual(unproved);
		expect(ended).toBe(true);
		expect(recorded(s)).toEqual([refusedFor("passkey_refused", "alice")]);
	});

	it.each(["devices", "factors"] as const)(
		"answers 503 where the %s cannot be told, removing nothing",
		async (down) => {
			const s = await serve();
			const used = await asserted(s, await registered(s));
			s.state.down = down;
			expect((await remove(s, used)).status).toBe(503);
			s.state.down = undefined;
			expect(await s.listed()).toHaveLength(1);
			expect(recorded(s)).toEqual([]);
		},
	);

	/** Fails the next such call of the store's in a way no one asks again after. */
	const failing = (s: Served, call: Parameters<Served["store"]["beforeNext"]>[0], space: string) =>
		s.store.beforeNext(call, space, () => Promise.reject(new Error("broken")));
	const unsure = {
		kind: "device_passkey.removal.unsure",
		subject: "alice",
		attributes: { entry: phones, device: digest("phone-1"), source },
	};

	it("records nothing where it fails before the passkey is to be ended", async () => {
		const s = await serve();
		const used = await asserted(s, await registered(s));
		failing(s, "replaceIf", "webauthn-store.challenges");
		expect((await remove(s, used)).status).toBe(500);
		expect(await s.listed()).toHaveLength(1);
		expect(recorded(s)).toEqual([]);
	});

	it("is recorded as unsure where it fails as the passkey is to be ended", async () => {
		const s = await serve();
		const used = await asserted(s, await registered(s));
		failing(s, "batchAcross", "webauthn-store.credentials");
		expect((await remove(s, used)).status).toBe(500);
		expect(await s.listed()).toHaveLength(1);
		expect(recorded(s)).toEqual([unsure]);
	});

	it("is recorded as unsure where the passkey is ended and only its witness's mark stays", async () => {
		const s = await serve();
		const used = await asserted(s, await registered(s));
		s.state.down = "holding";
		expect((await remove(s, used)).status).toBe(503);
		expect(await s.listed()).toEqual([]);
		expect(recorded(s)).toEqual([unsure]);
	});

	it("answers a proof that is no string 400, its assertion left unspent", async () => {
		const s = await serve();
		const used = await asserted(s, await registered(s));
		const { assertion } = used;
		const answer = await s.send("removal", { device_proof: 7, assertion });
		expect(answer).toMatchObject({ status: 400, body: { error: "invalid_request" } });
		expect((await remove(s, used)).status).toBe(200);
	});

	it.each<Record<string, unknown>>([
		{},
		{ device_proof: 7, assertion: {} },
		{ device_proof: "p" },
		{ device_proof: "p", assertion: [] },
		{ device_proof: "p", assertion: { id: "a" } },
	])("answers a malformed request 400, no key asked for: %j", async (body) => {
		const s = await serve();
		expect(await s.send("removal", body)).toMatchObject({
			status: 400,
			body: { error: "invalid_request" },
		});
		expect(s.asked).toEqual([]);
		expect(s.events).toEqual([]);
	});

	it("is counted with the registrations of its source", async () => {
		const s = await serve({ requests: 3 });
		const used = await asserted(s, await registered(s));
		expect(await remove(s, used)).toMatchObject({ status: 429, body: { error: "rate_limited" } });
	});
});
