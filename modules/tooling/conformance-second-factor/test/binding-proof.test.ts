import { describe, expect, it } from "vitest";
import { bindingProofUnasked } from "../src/main.ts";

describe("the sections under which a pattern's app asks no proof before a first binding", () => {
	it("sets mfa-binding-proof to ask none where the app composes it, and nothing where it does not", () => {
		expect(bindingProofUnasked(["@mod/mfa", "@mod/mfa-binding-proof"])).toEqual({
			"mfa-binding-proof": { mode: "never" },
		});
		expect(bindingProofUnasked(["@mod/mfa"])).toEqual({});
	});
});
