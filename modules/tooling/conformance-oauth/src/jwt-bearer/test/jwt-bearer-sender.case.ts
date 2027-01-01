import { createHash, generateKeyPairSync, type KeyObject, randomUUID, sign } from "node:crypto";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { areaTarget, type Started, sceneOf } from "@mod/conformance";
import { identityArea } from "@mod/conformance-identity";
import { keysArea } from "@mod/conformance-keys";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type ClientScene, oauthArea } from "../../main.ts";

const grantType = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const issuer = "https://issuer.example";
const devices = "https://devices.example";
const pem = (k: KeyObject, type: "pkcs8" | "spki") => k.export({ format: "pem", type }).toString();
const provider = generateKeyPairSync("ed25519");
/** Two devices of one issuer, each with a key of its own; the user is linked to the first. */
const deviceKeys = {
	"device-1": generateKeyPairSync("ed25519"),
	"device-2": generateKeyPairSync("ed25519"),
};
type Handle = keyof typeof deviceKeys;
/** The app every handset is: public, so what it holds is no credential. */
const app: ClientScene = {
	id: "app",
	kind: "public",
	method: "none",
	grants: [grantType],
	scopes: ["read"],
	defaultScopes: ["read"],
};

/** The device ledger: a device's own key by its handle; 404 for any other. */
let ledger: Server;
function startLedger(): Promise<string> {
	ledger = createServer(async (request, response) => {
		let body = "";
		for await (const chunk of request) body += chunk;
		const { subject } = JSON.parse(body) as { subject?: string };
		const own = subject && subject in deviceKeys ? deviceKeys[subject as Handle] : undefined;
		response.writeHead(own ? 200 : 404, { "content-type": "application/json" });
		const keys = [own?.publicKey.export({ format: "jwk" })];
		response.end(own ? JSON.stringify({ keys, algorithms: ["EdDSA"] }) : "{}");
	});
	return new Promise((resolve) =>
		ledger.listen(0, "127.0.0.1", () => {
			const { port } = ledger.address() as AddressInfo;
			resolve(`http://127.0.0.1:${port}/signer-keys`);
		}),
	);
}

const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
const signed = (header: object, body: object, by: Handle) => {
	const input = `${b64({ alg: "EdDSA", ...header })}.${b64(body)}`;
	return `${input}.${sign(null, Buffer.from(input), deviceKeys[by].privateKey).toString("base64url")}`;
};
/** The JWK thumbprint (RFC 7638) of a device's key: its members in order, hashed. */
const thumbprint = (of: Handle) => {
	const { crv, kty, x } = deviceKeys[of].publicKey.export({ format: "jwk" });
	return createHash("sha256").update(JSON.stringify({ crv, kty, x })).digest("base64url");
};
const seconds = () => Math.floor(Date.now() / 1000);
const assertion = (by: Handle) =>
	signed(
		{ typ: "JWT" },
		{
			iss: devices,
			sub: by,
			aud: issuer,
			iat: seconds(),
			exp: seconds() + 120,
			jti: randomUUID(),
		},
		by,
	);
const proof = (by: Handle) =>
	signed(
		{ typ: "dpop+jwt", jwk: deviceKeys[by].publicKey.export({ format: "jwk" }) },
		{ htm: "POST", htu: `${issuer}/oauth/token`, iat: seconds(), jti: randomUUID() },
		by,
	);

async function grant(base: string, assertion: string, dpop?: string) {
	const res = await fetch(`${base}/oauth/token`, {
		method: "POST",
		headers: {
			"content-type": "application/x-www-form-urlencoded",
			"x-forwarded-proto": "https",
			"x-forwarded-for": "198.51.100.31",
			...(dpop === undefined ? {} : { dpop }),
		},
		body: new URLSearchParams({ client_id: app.id, grant_type: grantType, assertion }),
	});
	return { status: res.status, body: (await res.json()) as Record<string, string> };
}

describe.runIf(areaTarget().can("trusted-issuers"))(
	"C. jwt-bearer taking a device's assertion from that device alone",
	() => {
		let base = "";
		let running: Started;
		beforeAll(async () => {
			const keysUrl = await startLedger();
			running = await areaTarget().start(
				sceneOf(
					keysArea.part({
						signing: {
							kid: "js",
							alg: "EdDSA",
							privatePem: pem(provider.privateKey, "pkcs8"),
							publicPem: pem(provider.publicKey, "spki"),
						},
					}),
					identityArea.part({
						origin: issuer,
						users: [
							{
								identifier: "alice",
								password: "correct horse battery",
								subject: "user-alice",
								upstream: { idp: "devices", subject: "device-1" },
							},
						],
					}),
					oauthArea.part({
						issuer,
						clients: [app],
						dpop: true,
						jwtBearer: {
							issuers: [
								{
									issuer: devices,
									linked: { upstream: "devices", keysUrl, senderProvesSignerKey: true },
								},
							],
						},
					}),
				),
			);
			if (running.kind !== "running") throw new Error(running.output);
			base = running.baseUrl;
		});
		afterAll(async () => {
			if (running?.kind === "running") await running.stop();
			await new Promise((done) => ledger?.close(done));
		});

		it("gives whoever else brings the assertion nothing, and leaves it to the device that signed it", async () => {
			const taken = assertion("device-1");
			const other = proof("device-2");
			for (const theirs of [undefined, other]) {
				const res = await grant(base, taken, theirs);
				expect([res.status, res.body.error, res.body.error_description]).toEqual([
					400,
					"invalid_grant",
					"the request does not prove a key of the assertion's signer",
				]);
			}
			// The proof sent with it is used up, as every proof is; the assertion is not.
			expect((await grant(base, taken, other)).body.error).toBe("invalid_dpop_proof");
			const own = await grant(base, taken, proof("device-1"));
			expect([own.status, own.body.token_type]).toEqual([200, "DPoP"]);
			const [, payload = ""] = (own.body.access_token ?? "").split(".");
			const claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
			expect(claims).toMatchObject({ sub: "user-alice", cnf: { jkt: thumbprint("device-1") } });
		});
	},
);
