import { execFile } from "node:child_process";
import { createHash, X509Certificate } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { fakeHttp, type Scripted } from "@mod/conformance";
import { exportJWK, generateKeyPair, type JWK, jwtVerify, SignJWT } from "jose";

/** A client's certificate and its key (PKCS8), both in PEM. */
export interface EntraCredential {
	readonly certificate: string;
	readonly privateKey: string;
}

/** A new self-signed certificate with its RSA key, kept on no disk past the call. */
export async function entraCredential(): Promise<EntraCredential> {
	const dir = await mkdtemp(join(tmpdir(), "federation-entra-"));
	try {
		const [key, cert] = [join(dir, "key.pem"), join(dir, "cert.pem")];
		const made = [
			"req",
			"-x509",
			"-newkey",
			"rsa:2048",
			"-nodes",
			"-days",
			"2",
			"-subj",
			"/CN=client",
		];
		await promisify(execFile)("openssl", [...made, "-keyout", key, "-out", cert]);
		return { certificate: await readFile(cert, "utf8"), privateKey: await readFile(key, "utf8") };
	} finally {
		await rm(dir, { recursive: true, force: true });
	}
}

/** How the fake Entra answers one authorization. */
export interface EntraAuthorized {
	/** The user's object ID in the directory. */
	readonly oid: string;
	/** Claims in place of the ones it gives; one that is undefined is left out. */
	readonly claims?: Readonly<Record<string, unknown>>;
	/** The tenant whose issuer the id_token names, where not the one asked. */
	readonly issuedBy?: string;
	/** Signs with the key only the other tenant's set holds, or one no set holds. */
	readonly signedWith?: "other-tenant" | "unpublished";
}

interface Granted extends EntraAuthorized {
	readonly tenant: string;
	readonly nonce: string;
	readonly challenge: string;
	readonly redirectUri: string;
	used?: boolean;
}

const uuidPath = /^\/([0-9a-f-]{36})\/(.+)$/;

/**
 * Entra on plain http at loopback, for the scenes, with two tenants (`tenants`): each has a key set
 * of its own, one key in both. It takes the client by an assertion alone, signed with the key of a
 * certificate registered and each used once, sends no `iss` in a callback, and says when and how
 * the user logged in, as a registration with those optional claims does.
 */
export async function fakeEntra(client: {
	readonly id: string;
	readonly tenants: readonly [string, string];
	/** The certificates its registration holds. */
	readonly certificates: readonly string[];
}) {
	const keyOf = async (kid: string) => {
		const pair = await generateKeyPair("RS256", { extractable: true });
		// As Entra publishes one: it names no `alg`.
		const jwk: JWK = { ...(await exportJWK(pair.publicKey)), kid, use: "sig" };
		return { kid, key: pair.privateKey, jwk };
	};
	const [shared, only, unpublished] = await Promise.all(["shared", "only", "none"].map(keyOf));
	if (!shared || !only || !unpublished) throw new Error("no keys");
	const [home, other] = client.tenants;
	const keySets = new Map([
		[home, [shared.jwk]],
		[other, [shared.jwk, only.jwk]],
	]);
	const registered = new Map(
		client.certificates.map((pem) => {
			const read = new X509Certificate(pem);
			return [createHash("sha256").update(read.raw).digest("base64url"), read.publicKey];
		}),
	);
	const codes = new Map<string, Granted>();
	const tokenCalls: string[] = [];
	const idTokens: string[] = [];
	const assertions = new Set<string>();
	let n = 0;
	/** Whether the form proves the client by an assertion this registration takes, and takes once. */
	const authenticated = async (form: URLSearchParams, endpoint: string) => {
		if (
			form.get("client_id") !== client.id ||
			form.has("client_secret") ||
			form.get("client_assertion_type") !== "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
		) {
			return false;
		}
		try {
			const { payload } = await jwtVerify(
				form.get("client_assertion") ?? "",
				(header) => {
					const key = registered.get(String(header["x5t#S256"]));
					if (!key) throw new Error("no certificate registered by that thumbprint");
					return key;
				},
				{
					algorithms: ["PS256"],
					issuer: client.id,
					subject: client.id,
					audience: endpoint,
					requiredClaims: ["exp", "nbf", "jti"],
				},
			);
			const { jti = "", exp = 0, nbf = 0 } = payload;
			if (exp - nbf > 600 || assertions.has(jti)) return false;
			assertions.add(jti);
			return true;
		} catch {
			return false;
		}
	};
	const token = async (tenant: string, form: URLSearchParams, base: string): Promise<Scripted> => {
		const code = form.get("code") ?? "";
		tokenCalls.push(code);
		if (!(await authenticated(form, `${base}/${tenant}/oauth2/v2.0/token`))) {
			return { status: 401, json: { error: "invalid_client" } };
		}
		const granted = codes.get(code);
		const challenge = createHash("sha256")
			.update(form.get("code_verifier") ?? "")
			.digest("base64url");
		if (
			!granted ||
			granted.used ||
			granted.tenant !== tenant ||
			form.get("grant_type") !== "authorization_code" ||
			form.get("redirect_uri") !== granted.redirectUri ||
			challenge !== granted.challenge
		) {
			return { status: 400, json: { error: "invalid_grant" } };
		}
		granted.used = true;
		const now = Math.floor(Date.now() / 1000);
		const by = { "other-tenant": only, unpublished, shared }[granted.signedWith ?? "shared"];
		const idToken = await new SignJWT({
			iss: `${base}/${granted.issuedBy ?? tenant}/v2.0`,
			aud: client.id,
			// Pairwise: the user's for this client alone, never what a user is known by.
			sub: createHash("sha256").update(`${client.id} ${granted.oid}`).digest("base64url"),
			tid: tenant,
			oid: granted.oid,
			nonce: granted.nonce,
			auth_time: now,
			amr: ["pwd"],
			iat: now,
			nbf: now,
			exp: now + 3600,
			ver: "2.0",
			...granted.claims,
		})
			.setProtectedHeader({ typ: "JWT", alg: "RS256", kid: by.kid })
			.sign(by.key);
		idTokens.push(idToken);
		return {
			json: {
				token_type: "Bearer",
				scope: "openid profile",
				expires_in: 3599,
				access_token: `entra-access-${code}`,
				id_token: idToken,
			},
		};
	};
	const fake = await fakeHttp((asked, base) => {
		const [, tenant = "", at] = uuidPath.exec(asked.path) ?? [];
		const keys = keySets.get(tenant);
		if (keys && at === "discovery/v2.0/keys") return { json: { keys } };
		if (keys && at === "oauth2/v2.0/token" && asked.method === "POST") {
			return token(tenant, new URLSearchParams(asked.body), base);
		}
		return { status: 404, json: { error: "not_found" } };
	});
	return {
		/** The authority every tenant is under. */
		base: fake.base,
		/** The token requests made, by the code they carried. */
		tokenCalls,
		/** The id_tokens it gave, in order. */
		idTokens,
		/**
		 * Authorizes the request a start sent the browser to, as the user would at Entra, and answers
		 * the callback query Entra would send the browser back with.
		 */
		authorize(location: string, as: EntraAuthorized): URLSearchParams {
			const at = new URL(location);
			const [, tenant = "", path] = uuidPath.exec(at.pathname) ?? [];
			const asked = at.searchParams;
			if (
				at.origin !== fake.base ||
				!keySets.has(tenant) ||
				path !== "oauth2/v2.0/authorize" ||
				asked.get("client_id") !== client.id ||
				asked.get("response_type") !== "code" ||
				asked.get("code_challenge_method") !== "S256"
			) {
				throw new Error(`not an authorization request Entra takes: ${location}`);
			}
			const code = `entra-code-${++n}`;
			codes.set(code, {
				...as,
				tenant,
				nonce: asked.get("nonce") ?? "",
				challenge: asked.get("code_challenge") ?? "",
				redirectUri: asked.get("redirect_uri") ?? "",
			});
			return new URLSearchParams({ code, state: asked.get("state") ?? "", session_state: "s" });
		},
		stop: () => fake.stop(),
	};
}
