import { getCACertificates, setDefaultCACertificates } from "node:tls";
import { expect, it, vi } from "vitest";
import { authority } from "../../../../test/fixtures/certificates.ts";
import { trustedHere } from "../trust.ts";

it("tells what this process trusts: node's default, OpenSSL's store only by its flag, or a set the app chose", () => {
	const started = getCACertificates("default");
	expect(trustedHere()).toBe("default");
	try {
		for (const chosen of [[], [authority]]) {
			setDefaultCACertificates(chosen);
			// A set as narrow as the app chose goes as it is, never widened to a store.
			expect(trustedHere()).toHaveLength(chosen.length);
			expect(trustedHere()).toBeInstanceOf(Array);
		}
		setDefaultCACertificates([]);
		expect(trustedHere(true)).toBe("openssl-store");
	} finally {
		setDefaultCACertificates(started);
	}
	vi.stubEnv("NODE_OPTIONS", "--use-openssl-ca");
	// The flag alone, beside a set naming more than the extras, is no store.
	expect(trustedHere()).not.toBe("openssl-store");
	vi.unstubAllEnvs();
});
