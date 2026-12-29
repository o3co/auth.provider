import { createHash, createPrivateKey, X509Certificate } from "node:crypto";
import { UpstreamMismatch } from "@mod/upstreams";
import { compactVerify, decodeJwt, decodeProtectedHeader } from "jose";
import { beforeAll, describe, expect, it } from "vitest";
import { type AssertionParts, assertionOf } from "../src/client-assertion/assertion.ts";
import { type Credential, credentialOf } from "./fixtures/certificates.ts";

const now = 1_800_000_000_500;
const seconds = 1_800_000_000;
const audience = "https://login.test/t/oauth2/v2.0/token";

let rsa: Credential;
let other: Credential;
let short: Credential;
let ec: Credential;
let pss: Credential;
beforeAll(async () => {
	[rsa, other, short, ec, pss] = await Promise.all([
		credentialOf("rsa"),
		credentialOf("rsa"),
		credentialOf("short"),
		credentialOf("ec"),
		credentialOf("pss"),
	]);
});

/** A runtime whose random bytes differ at each call. */
const runtime = (at: number) => {
	let calls = 0;
	return {
		clock: { now: () => at },
		random: { bytes: (length: number) => new Uint8Array(length).fill(++calls) },
	};
};
const made = (more: Partial<AssertionParts> = {}, at = now) =>
	assertionOf(
		{
			clientId: "client",
			audience,
			certificate: rsa.cert,
			privateKey: rsa.key,
			alg: "PS256",
			lifetimeSeconds: 300,
			...more,
		},
		runtime(at),
	);

describe("the client's assertion", () => {
	it("verifies under the certificate's key as PS256, by a verifier that is not its signer", async () => {
		const jwt = await made()();
		const { publicKey } = new X509Certificate(rsa.cert);
		await expect(compactVerify(jwt, publicKey, { algorithms: ["PS256"] })).resolves.toBeDefined();
		const stranger = new X509Certificate(other.cert).publicKey;
		await expect(compactVerify(jwt, stranger, { algorithms: ["PS256"] })).rejects.toThrow();
	});

	it("names the certificate by the SHA-256 of its DER, and nothing else but its algorithm and type", async () => {
		// The DER read from the PEM's own base64, not by the X.509 reader the module uses.
		const der = Buffer.from(rsa.cert.replace(/-----[^-]+-----|\s/g, ""), "base64");
		expect(decodeProtectedHeader(await made()())).toEqual({
			alg: "PS256",
			typ: "JWT",
			"x5t#S256": createHash("sha256").update(der).digest("base64url"),
		});
	});

	it("says the client as issuer and subject, the audience as one string, and its lifetime from now", async () => {
		expect(decodeJwt(await made({ lifetimeSeconds: 600 })())).toEqual({
			iss: "client",
			sub: "client",
			aud: audience,
			jti: expect.stringMatching(/^[A-Za-z0-9_-]{22}$/),
			iat: seconds,
			nbf: seconds,
			exp: seconds + 600,
		});
	});

	it("is new at each call, with an ID of its own", async () => {
		const assertion = made();
		const [one, two] = [await assertion(), await assertion()];
		expect(decodeJwt(one).jti).not.toBe(decodeJwt(two).jti);
	});

	it("is not refused for the certificate's dates, which the upstream judges", async () => {
		const { validFrom, validTo } = new X509Certificate(rsa.cert);
		const day = 86_400_000;
		for (const at of [Date.parse(validFrom) - day, Date.parse(validTo) + day]) {
			await expect(made({}, at)()).resolves.toBeDefined();
		}
	});

	it("refuses a certificate or key it cannot sign with, at its setting, naming no value", () => {
		const pkcs1 = createPrivateKey(rsa.key).export({ format: "pem", type: "pkcs1" }).toString();
		const cases: Record<string, [Partial<AssertionParts>, "certificate" | "private-key"]> = {
			"a sample left as the certificate": [
				{ certificate: "REPLACE-CERTIFICATE-PEM" },
				"certificate",
			],
			"a certificate's PEM around no certificate": [
				{ certificate: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----" },
				"certificate",
			],
			"two certificates": [{ certificate: rsa.cert + other.cert }, "certificate"],
			"a sample left as the key": [{ privateKey: "REPLACE-PRIVATE-KEY-PEM" }, "private-key"],
			"a key in PKCS1": [{ privateKey: pkcs1 }, "private-key"],
			"two keys": [{ privateKey: rsa.key + other.key }, "private-key"],
			"an EC key": [{ certificate: ec.cert, privateKey: ec.key }, "private-key"],
			"a key kept to RSA-PSS": [{ certificate: pss.cert, privateKey: pss.key }, "private-key"],
			"an RSA key under 2048 bits": [
				{ certificate: short.cert, privateKey: short.key },
				"private-key",
			],
			"a key that is not the certificate's": [{ privateKey: other.key }, "private-key"],
		};
		for (const [named, [parts, at]] of Object.entries(cases)) {
			let thrown: unknown;
			try {
				made(parts);
			} catch (error) {
				thrown = error;
			}
			expect(UpstreamMismatch.is(thrown), named).toBe(true);
			if (!UpstreamMismatch.is(thrown)) continue;
			expect(thrown.at, named).toEqual([at]);
			for (const value of Object.values(parts)) {
				for (const line of String(value).split("\n").filter(Boolean)) {
					expect(thrown.message, named).not.toContain(line);
				}
			}
		}
	});
});
