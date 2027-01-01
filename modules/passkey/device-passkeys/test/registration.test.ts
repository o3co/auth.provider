import { passkeys, registrations } from "@mod/passkeys";
import {
	type CreationOptions,
	type RequestOptions,
	softwareAuthenticator,
} from "@mod/webauthn/testing";
import { describe, expect, it } from "vitest";
import {
	answered,
	asserted,
	digest,
	during,
	page,
	phones,
	refusals,
	refusedFor,
	registered,
	type Served,
	serve,
	signed,
	stopped,
	unproved,
} from "./serving.ts";

describe("a first passkey from a device", () => {
	it("is registered on the device's proof alone, kept as registered on that device", async () => {
		const s = await serve();
		const options = await s.options();
		expect(options).toMatchObject({ status: 200, body: { kind: "creation" } });
		expect(options.headers.get("cache-control")).toContain("no-store");
		const authenticator = softwareAuthenticator();
		const kept = await s.verify(options, authenticator, { more: { nickname: "My phone" } });
		const [passkey] = await s.app.get(registrations).listed("alice");
		expect(passkey).toMatchObject({ nickname: "My phone", transports: [expect.any(String)] });
		expect(answered(kept)).toEqual({
			status: 200,
			body: { credentialId: passkey?.id, transports: passkey?.transports, backedUp: false },
		});
		const requester = { by: "test", id: "login" };
		const login = (await s.app.get(passkeys).challenge(requester)).options as RequestOptions;
		expect(
			await s.app.get(passkeys).assert(authenticator.get(login, page), requester),
		).toMatchObject({
			subject: "alice",
			registrar: { by: "device-passkeys", id: digest("phone-1") },
		});
		expect(
			s.events.map(({ kind, subject, attributes }) => ({ kind, subject, attributes })),
		).toEqual([
			{
				kind: "device_passkey.registered",
				subject: "alice",
				attributes: {
					entry: phones,
					device: digest("phone-1"),
					first: "true",
					source: "198.51.100.1",
				},
			},
		]);
	});

	it("asks for the proof of each step, for no client and by any of the device's keys", async () => {
		const s = await serve();
		await registered(s);
		expect(s.asked).toEqual(
			Array(2).fill({ typ: "device-passkey+jwt", entries: [phones], maxLifetimeMs: 60_000 }),
		);
	});
});

describe("a later passkey from a device", () => {
	it("needs a passkey the subject holds, used with user verification", async () => {
		const s = await serve();
		const { assertion, challenge } = await asserted(s, await registered(s), "phone-2");
		const options = await s.options(assertion, challenge, "phone-2");
		expect(options).toMatchObject({ status: 200, body: { kind: "creation" } });
		const kept = await s.verify(options, softwareAuthenticator(), { signer: "phone-2" });
		expect(kept.status).toBe(200);
		expect(await s.listed()).toHaveLength(2);
		expect(s.events.at(-1)?.attributes).toMatchObject({
			device: digest("phone-2"),
			first: "false",
		});
	});

	it("is refused where the assertion is spent, or its challenge was made for another device", async () => {
		const s = await serve();
		// Of no count, so that the challenge alone tells an assertion sent again.
		const holder = await registered(s, softwareAuthenticator({ countless: true }));
		const { assertion, challenge } = await asserted(s, holder);
		expect(answered(await s.options(assertion, challenge, "phone-2"))).toEqual(unproved);
		const again = await asserted(s, holder);
		expect((await s.options(again.assertion, again.challenge)).status).toBe(200);
		expect(answered(await s.options(again.assertion, again.challenge))).toEqual(unproved);
		expect(refusals(s)).toEqual(Array(2).fill(refusedFor("passkey_refused", "alice")));
	});

	it("is refused where the passkey asserted is another subject's", async () => {
		const s = await serve();
		await registered(s);
		const bobs = softwareAuthenticator();
		const first = await s.options(undefined, undefined, "phone-b", "bob");
		await s.verify(first, bobs, { signer: "phone-b", subject: "bob" });
		const { assertion, challenge } = await asserted(s, bobs);
		expect(answered(await s.options(assertion, challenge))).toEqual(unproved);
		expect(refusals(s)).toEqual([refusedFor("another_subject", "alice")]);
	});

	it.each(["discouraged", "preferred"] as const)(
		"asks for user verification where passkeys' section says %s, and is refused without it",
		async (verification) => {
			const s = await serve({}, { passkeys: { "user-verification": verification } });
			const holder = await registered(s);
			const { body } = await s.options();
			const given = body.options as RequestOptions;
			expect(given.userVerification).toBe("required");
			// As an authenticator whose browser did not hold it to the options answers.
			const unverified = holder.get({ ...given, userVerification: "discouraged" }, page);
			expect(answered(await s.options(unverified, given.challenge))).toEqual(unproved);
			expect(refusals(s)).toEqual([refusedFor("user_not_verified", "alice")]);
			const { assertion, challenge } = await asserted(s, holder);
			expect((await s.options(assertion, challenge)).status).toBe(200);
		},
	);

	it("is registered by options asked while none was held, whatever was registered meanwhile", async () => {
		const s = await serve();
		const [one, other] = [await s.options(), await s.options()];
		expect((await s.verify(one)).status).toBe(200);
		expect((await s.verify(other)).status).toBe(200);
		expect(s.events.map(({ attributes }) => attributes?.first)).toEqual(["true", "false"]);
	});

	it("is refused where the subject was revoked since the passkey was asked for", async () => {
		const s = await serve();
		const { assertion, challenge } = await asserted(s, await registered(s));
		s.advance(1000);
		await s.revoke();
		expect(answered(await s.options(assertion, challenge))).toEqual(unproved);
		expect(refusals(s)).toEqual([refusedFor("revoked", "alice")]);
	});

	it("is refused where the revocation lands as the options are made, whichever read it lands before", async () => {
		let landings = 0;
		for (let read = 1; read === landings + 1; read++) {
			const s = await serve();
			const { assertion, challenge } = await asserted(s, await registered(s));
			let left = read;
			const before = async () => {
				left -= 1;
				if (left > 0) return s.store.beforeNext("get", "webauthn-store.subjects", before);
				landings += 1;
				s.advance(1000);
				await s.revoke();
				s.advance(1000);
			};
			s.store.beforeNext("get", "webauthn-store.subjects", before);
			const options = await s.options(assertion, challenge);
			if (landings === read) expect(answered(options), String(read)).toEqual(unproved);
			await stopped();
		}
		expect(landings).toBeGreaterThan(1);
	});

	it("is registered with all asked anew after a revocation", async () => {
		const s = await serve();
		const holder = await registered(s);
		s.advance(1000);
		await s.revoke();
		s.advance(1000);
		const { assertion, challenge } = await asserted(s, holder);
		expect((await s.verify(await s.options(assertion, challenge))).status).toBe(200);
		expect(await s.listed()).toHaveLength(2);
	});
});

describe("a device proof at the registration routes", () => {
	const challenge = "c".repeat(43);
	it.each<[string, Record<string, unknown>]>([
		["another purpose", { purpose: "login" }],
		["the other route's purpose", { purpose: "registration" }],
		["a challenge where no assertion is sent", { purpose: "registration-options", challenge }],
	])("is refused at options where it names %s", async (_, claims) => {
		const s = await serve();
		expect(
			answered(await s.send("registration/options", { device_proof: signed(claims) })),
		).toEqual(unproved);
		expect(refusals(s)).toEqual([refusedFor("another_use")]);
	});

	it("is refused at options where it names not the challenge its assertion answers", async () => {
		const s = await serve();
		const { assertion } = await asserted(s, await registered(s));
		expect(answered(await s.options(assertion))).toEqual(unproved);
		expect(answered(await s.options(assertion, challenge))).toEqual(unproved);
		expect(refusals(s)).toEqual(Array(2).fill(refusedFor("another_use")));
	});

	it.each<[string, Record<string, unknown>]>([
		["another purpose", { purpose: "registration-options" }],
		["another challenge", { challenge }],
		["no challenge", { challenge: undefined }],
	])("is refused at verify where it names %s, and nothing is kept", async (_, claims) => {
		const s = await serve();
		const answer = await s.verify(await s.options(), softwareAuthenticator(), { claims });
		expect(answered(answer)).toEqual(unproved);
		expect(refusals(s)).toEqual([refusedFor("another_use")]);
		expect(await s.listed()).toEqual([]);
	});

	it("is refused where its device is not trusted, or is not the one the options were made for", async () => {
		const s = await serve();
		const other = await s.verify(await s.options(), softwareAuthenticator(), { signer: "phone-2" });
		expect(answered(other)).toEqual(unproved);
		s.state.trusted = false;
		expect(answered(await s.options())).toEqual(unproved);
		expect(refusals(s)).toEqual([
			refusedFor("passkey_refused", "alice"),
			refusedFor("untrusted_device"),
		]);
		expect(await s.listed()).toEqual([]);
	});
});

describe("a subject that holds a second factor", () => {
	const notAllowed = { status: 403, body: { error: "not_allowed" } };

	it("is given no options, and its passkey is not asked for", async () => {
		const s = await serve();
		const holder = await registered(s);
		const { assertion, challenge } = await asserted(s, holder);
		s.state.factors.add("alice");
		// Refused before it is read whether the subject holds a passkey.
		s.state.down = "holding";
		expect(answered(await s.options())).toEqual(notAllowed);
		expect(answered(await s.options(assertion, challenge))).toEqual(notAllowed);
		expect(refusals(s)).toEqual(Array(2).fill(refusedFor("second_factor_held", "alice")));
		// The refusal took no challenge: the same assertion is good once the factor is gone.
		s.state.factors.clear();
		s.state.down = undefined;
		expect((await s.options(assertion, challenge)).status).toBe(200);
	});

	it("registers none where the factor was bound since the options, writing nothing", async () => {
		const s = await serve();
		const options = await s.options();
		s.state.factors.add("alice");
		const written = during(s, () => {});
		expect(answered(await s.verify(options))).toEqual(notAllowed);
		expect(written()).toBe(false);
		expect(refusals(s)).toEqual([refusedFor("second_factor_held", "alice")]);
		expect(await s.listed()).toEqual([]);
	});

	it("holds up no other subject", async () => {
		const s = await serve();
		s.state.factors.add("alice");
		const options = await s.options(undefined, undefined, "phone-b", "bob");
		const bob = { signer: "phone-b", subject: "bob" };
		expect((await s.verify(options, softwareAuthenticator(), bob)).status).toBe(200);
	});

	it("is not asked for where the section says none are kept", async () => {
		const s = await serve({ "second-factors": "none" }, { keepsFactors: false });
		await registered(s);
		expect(await s.listed()).toHaveLength(1);
	});
});

describe("what lands as the passkey is written", () => {
	it.each<[string, (s: Served) => Promise<void> | void, object, string]>([
		[
			"a second factor",
			(s) => {
				s.state.factors.add("alice");
			},
			{ status: 403, body: { error: "not_allowed" } },
			"second_factor_held",
		],
		["a revocation", (s) => s.revoke(), unproved, "revoked"],
	])("leaves nothing of it usable: %s", async (_, landing, answer, reason) => {
		const s = await serve();
		const options = await s.options();
		const landed = during(s, () => landing(s));
		expect(answered(await s.verify(options))).toEqual(answer);
		expect(landed()).toBe(true);
		expect(refusals(s)).toEqual([refusedFor(reason, "alice")]);
		expect(await s.listed()).toEqual([]);
	});

	it("leaves nothing of it where the factor can then not be told, answering 503", async () => {
		const s = await serve();
		const options = await s.options();
		const landed = during(s, () => {
			s.state.down = "factors";
		});
		expect((await s.verify(options)).status).toBe(503);
		expect(landed()).toBe(true);
		expect(await s.listed()).toEqual([]);
		expect(s.events).toEqual([]);
	});

	it("is recorded as unsure where the passkey is kept and only its witness's mark is not", async () => {
		const s = await serve();
		const options = await s.options();
		s.state.unmarked = true;
		expect((await s.verify(options)).status).toBe(503);
		expect(await s.listed()).toHaveLength(1);
		expect(s.events).toMatchObject([
			{
				kind: "device_passkey.registration.unsure",
				subject: "alice",
				attributes: { entry: phones, device: digest("phone-1"), source: "198.51.100.1" },
			},
		]);
	});
});

describe("keeping the passkey", () => {
	it("is refused, and nothing written, where the subject was revoked since the options were made", async () => {
		const s = await serve();
		const options = await s.options();
		s.advance(1000);
		await s.revoke();
		const written = during(s, () => {});
		expect(answered(await s.verify(options))).toEqual(unproved);
		expect(written()).toBe(false);
		expect(refusals(s)).toEqual([refusedFor("revoked", "alice")]);
		expect(await s.listed()).toEqual([]);
	});

	it("answers 409 where the subject holds as many passkeys as it may, or the credential is kept already", async () => {
		const s = await serve({}, { passkeys: { "max-credentials": 1 } });
		const holder = await registered(s);
		const { assertion, challenge } = await asserted(s, holder);
		const full = await s.verify(await s.options(assertion, challenge));
		expect(full).toMatchObject({ status: 409, body: { error: "full" } });
		const [credentialId] = await s.listed();
		const response = softwareAuthenticator();
		const options = await s.options(undefined, undefined, "phone-b", "bob");
		const made = options.body.options as CreationOptions;
		const conflict = await s.send("registration/verify", {
			device_proof: signed(
				{ purpose: "registration", challenge: made.challenge },
				"phone-b",
				"bob",
			),
			response: response.create(made, page, { credentialId: credentialId as string }),
		});
		expect(conflict).toMatchObject({ status: 409, body: { error: "conflict" } });
		expect(refusals(s)).toEqual([refusedFor("full", "alice"), refusedFor("conflict", "bob")]);
	});
});

describe("the registration routes", () => {
	it.each<["registration/options" | "registration/verify", Record<string, unknown>]>([
		["registration/options", {}],
		["registration/options", { device_proof: 7 }],
		["registration/options", { device_proof: "p", assertion: "a" }],
		["registration/options", { device_proof: "p", assertion: null }],
		["registration/options", { device_proof: "p", assertion: { id: "a" } }],
		["registration/verify", { response: {} }],
		["registration/verify", { device_proof: "p" }],
		["registration/verify", { device_proof: "p", response: [] }],
		["registration/verify", { device_proof: "p", response: {} }],
	])("answer a malformed request to %s 400, no key asked for: %j", async (path, body) => {
		const s = await serve();
		expect(await s.send(path, body)).toMatchObject({
			status: 400,
			body: { error: "invalid_request" },
		});
		expect(s.asked).toEqual([]);
		expect(s.events).toEqual([]);
	});

	it.each([7, "", "a\u0000b"])("answer a nickname that is no label 400: %j", async (nickname) => {
		const s = await serve();
		const answer = await s.verify(await s.options(), undefined, { more: { nickname } });
		expect(answer).toMatchObject({ status: 400, body: { error: "invalid_request" } });
		expect(s.asked).toHaveLength(1);
		expect(await s.listed()).toEqual([]);
	});

	it.each(["devices", "factors"] as const)(
		"answer 503 where the %s cannot be told, keeping nothing",
		async (down) => {
			const s = await serve();
			const options = await s.options();
			s.state.down = down;
			expect((await s.options()).status).toBe(503);
			expect((await s.verify(options)).status).toBe(503);
			s.state.down = undefined;
			expect(await s.listed()).toEqual([]);
			expect(s.events).toEqual([]);
		},
	);

	it("are counted together by source, past the section's limit answered 429", async () => {
		const s = await serve({ requests: 2, window: "10s" });
		await registered(s);
		const limited = await s.options();
		expect(limited).toMatchObject({ status: 429, body: { error: "rate_limited" } });
		expect(Number(limited.headers.get("retry-after"))).toBeGreaterThan(0);
		const body = { device_proof: signed({ purpose: "registration-options" }) };
		expect((await s.send("registration/options", body, "198.51.100.2")).status).toBe(200);
		s.advance(9_999);
		expect((await s.options()).status).toBe(429);
		s.advance(1);
		expect((await s.options()).status).toBe(200);
	});
});
