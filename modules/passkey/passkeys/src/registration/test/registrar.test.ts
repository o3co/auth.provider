import { randomBytes } from "node:crypto";
import { challengeOf } from "@mod/webauthn";
import {
	type CreationOptions,
	testCeremonies as ceremoniesFor,
	type RequestOptions,
	softwareAuthenticator,
	testOrigin,
} from "@mod/webauthn/testing";
import { expect, it } from "vitest";
import { jointOver, memoryStores } from "../../../test/stores.ts";
import { keptChallenges } from "../../challenges/challenges.ts";
import type { Registrar } from "../../contract.ts";
import { passkeysOver } from "../../passkeys.ts";
import type { StoredPasskey } from "../../store.ts";
import { registrationsOver } from "../registrations.ts";

const at = { origin: testOrigin };
const app = { by: "test", id: "app" };
const phone: Registrar = { by: "devices", id: "phone" };
const noChallenge = { kind: "refused", reason: "no-challenge" };

/** Registrations and assertions over the same memory stores. */
function kept() {
	const stores = memoryStores(() => 1_000);
	const rp = { id: "rp.example", name: "RP", origins: [testOrigin], topOrigins: [], timeoutMs: 1 };
	const ceremonies = ceremoniesFor(
		rp,
		(n) => new Uint8Array(randomBytes(n)),
		() => 1_000,
	);
	const { records, recordOf } = jointOver(stores.passkeys);
	const challenges = keptChallenges(stores.challenges, () => 1_000, 120_000, stores.registrations);
	const parts = { ceremonies, records, challenges, verification: "preferred" as const };
	const registrations = registrationsOver({
		...parts,
		max: 10,
		freshHandle: () => randomBytes(32).toString("base64url"),
		settle: async () => {},
	});
	const passkeys = passkeysOver(parts);
	const authenticator = softwareAuthenticator();
	/** A response to options made for `registrar`. */
	const created = async (registrar?: Registrar) =>
		authenticator.create(
			(await registrations.creation("sam", registrar)).options as CreationOptions,
			at,
		);
	const redeemed = (response: unknown, registrar?: Registrar) =>
		registrations.register("sam", response, undefined, undefined, registrar);
	/** An assertion by the passkey last made, and the challenge it answered. */
	const asserted = async () => {
		const options = (await passkeys.challenge(app)).options as RequestOptions;
		const answer = await passkeys.assert(authenticator.get(options, at), app);
		return { answer, challenge: options.challenge };
	};
	return { stores, registrations, recordOf, created, redeemed, asserted };
}

it("answers an assertion with the registrar its passkey was registered through, the challenge answered and the credential", async () => {
	const { registrations, created, redeemed, asserted } = kept();
	const response = await created(phone);
	expect((await redeemed(response, phone)).kind).toBe("registered");
	const first = await asserted();
	expect(first.answer).toMatchObject({
		kind: "asserted",
		registrar: phone,
		challenge: first.challenge,
		credentialId: response.id,
	});
	// The first assertion moved the count on; a name is set beside it. The registrar stays.
	expect(await registrations.renamed("sam", response.id, "phone")).toBe("renamed");
	expect((await asserted()).answer).toMatchObject({ kind: "asserted", registrar: phone });
});

it("answers no registrar for a passkey registered through none", async () => {
	const { created, redeemed, asserted } = kept();
	expect((await redeemed(await created())).kind).toBe("registered");
	const { answer } = await asserted();
	expect(answer.kind).toBe("asserted");
	expect(answer).not.toHaveProperty("registrar");
});

it("redeems a challenge made for a registrar with that one alone, and one made for none with none, taking it either way", async () => {
	const { created, redeemed } = kept();
	const cases: [string, Registrar | undefined, Registrar | undefined][] = [
		["made for one, redeemed with none", phone, undefined],
		["made for none, redeemed with one", undefined, phone],
		["another id", phone, { by: "devices", id: "tablet" }],
		["another module's", phone, { by: "others", id: "phone" }],
		["split elsewhere", phone, { by: "device", id: "sphone" }],
	];
	for (const [name, made, given] of cases) {
		const response = await created(made);
		expect(await redeemed(response, given), name).toEqual(noChallenge);
		expect(await redeemed(response, made), name).toEqual(noChallenge);
	}
	expect((await redeemed(await created(phone), { ...phone })).kind).toBe("registered");
});

it("leaves no registrar of a passkey removed", async () => {
	const { registrations, recordOf, created, redeemed } = kept();
	const response = await created(phone);
	await redeemed(response, phone);
	expect(await recordOf(response.id)).toMatchObject({ registrar: phone });
	await registrations.removed("sam", response.id);
	expect(await recordOf(response.id)).toEqual({ v: 1, subject: "sam", removed: true });
});

it("refuses an assertion whose passkey was registered again through another registrar meanwhile, its key and count the same, leaving that record as it is", async () => {
	const none = undefined;
	const cases: [string, Registrar | undefined, Registrar | undefined][] = [
		["another id", phone, { by: "devices", id: "tablet" }],
		["another module's", phone, { by: "others", id: "phone" }],
		["none, where it had one", phone, none],
		["one, where it had none", none, phone],
	];
	for (const [name, made, replacing] of cases) {
		const { stores, recordOf, created, redeemed, asserted } = kept();
		const response = await created(made);
		await redeemed(response, made);
		const { registrar: _, ...rest } = (await recordOf(response.id)) as { registrar?: Registrar };
		const replaced = { ...rest, ...(replacing ? { registrar: replacing } : {}) };
		stores.raceCredentials(() => replaced as unknown as StoredPasskey);
		expect((await asserted()).answer, name).toEqual({ kind: "refused", reason: "raced" });
		expect(await recordOf(response.id), name).toEqual(replaced);
	}
});

it("keeps a challenge made for a registrar in a format a host before registrars reads as none", async () => {
	const { stores, created } = kept();
	const read = async (registrar?: Registrar) => {
		const challenge = challengeOf(await created(registrar)) ?? "";
		return (await stores.registrations.update(challenge, () => undefined))?.before;
	};
	expect(await read(phone)).toMatchObject({ v: 3, registrar: phone });
	expect(await read()).toMatchObject({ v: 2 });
	expect(await read()).not.toHaveProperty("registrar");
});

it("throws, before a store is asked, a registrar whose part is no non-empty string", async () => {
	const { registrations, stores, created, redeemed } = kept();
	const response = await created(phone);
	stores.down.subjects.unavailable("read", "save");
	stores.down.registrations.unavailable("open", "update");
	stores.down.challenges.unavailable("open", "take");
	for (const registrar of [
		{ by: "", id: "x" },
		{ by: "devices", id: "" },
		{ by: "devices" },
		null,
	]) {
		const [name, given] = [JSON.stringify(registrar), registrar as never];
		await expect(registrations.creation("sam", given), name).rejects.toThrow(TypeError);
		await expect(redeemed(response, given), name).rejects.toThrow(TypeError);
	}
});
