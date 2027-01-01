import { bindingProofUnasked } from "@mod/conformance-second-factor";
import { describe, expect, it } from "vitest";
import type { PasskeyPart } from "../src/area.ts";
import { onPattern } from "../src/new.ts";

const part: PasskeyPart = { rpId: "as.example", origins: ["https://as.example"] };
const configOf = (modules: readonly string[]) => {
	const set = onPattern(part, { parts: {} }, modules);
	if (!("config" in set)) throw new Error("the part was left out");
	return set.config;
};

describe("the passkey part on a pattern's app", () => {
	it("takes the second-factor area's sections that ask no proof before a first binding, where a ledger keeps the witness too", () => {
		const proved = ["@mod/passkey-registration", "@mod/mfa-binding-proof"];
		for (const modules of [proved, [...proved, "@mod/passkey-witness-http"]]) {
			expect(bindingProofUnasked(modules)).not.toEqual({});
			expect(configOf(modules)).toMatchObject(bindingProofUnasked(modules));
		}
		expect(configOf(["@mod/passkey-registration"])).not.toHaveProperty("mfa-binding-proof");
	});

	it("is left out where a scene asks a device's key and the app takes none", () => {
		const device = { ...part, device: { issuer: "https://phones.example" } };
		expect(onPattern(device, { parts: {} }, ["@mod/passkeys"])).toHaveProperty("leaveOut");
		expect(onPattern(device, { parts: {} }, ["@mod/device-passkeys"])).toHaveProperty("config");
	});
});
