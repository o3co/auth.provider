import { createHash, randomBytes } from "node:crypto";
import { publicMembers } from "@mod/public-keys";

/** A call made to the fake ledger, as a fake HTTP server hands it on; header names lower case. */
export interface SignerLedgerCall {
	readonly method: string;
	readonly path: string;
	readonly headers: Readonly<Record<string, string | readonly string[] | undefined>>;
	readonly body: string;
}

/** An operator's ledger of one issuer's signers, each holding one key, behind a credential of its own. */
export interface SignerKeysLedger {
	/** The issuer whose signers it holds. */
	readonly issuer: string;
	readonly credential: string;
	/** `keys-url`, once the ledger is served at `base`. */
	url(base: string): string;
	/** Holds this public key for the signer, in place of any other; `storage` as the ledger words it. Throws for another signer's key: each holds its own. */
	enroll(signer: string, jwk: object, storage?: string): void;
	/** Revokes the signer: known still, with no key. */
	revoke(signer: string): void;
	/** Its answer to a call, or none for a call not to its URL. */
	answer(
		call: SignerLedgerCall,
	): { readonly status: number; readonly json?: Readonly<Record<string, unknown>> } | undefined;
}

const path = "/ledger/signer-keys";

/** The call's body as this module sends it, or none for any other. */
function askedIn(body: string) {
	try {
		const { issuer, subject, kid } = JSON.parse(body);
		const named = [issuer, subject, kid ?? ""].every((each) => typeof each === "string");
		return named ? { issuer, subject: String(subject) } : undefined;
	} catch {
		return undefined;
	}
}

/** A fake ledger answering this module's calls. What no right set-up sends, it refuses by a status read as unavailable, so a wrong one shows. */
export function signerKeysLedger(issuer: string): SignerKeysLedger {
	const credential = randomBytes(32).toString("base64url");
	const signers = new Map<string, Readonly<Record<string, unknown>> | "revoked">();
	const owners = new Map<string, string>();
	return {
		issuer,
		credential,
		url: (base) => `${base}${path}`,
		enroll(signer, jwk, storage) {
			const key = createHash("sha256")
				.update(JSON.stringify(publicMembers(jwk)))
				.digest("hex");
			if ((owners.get(key) ?? signer) !== signer) throw new Error("another signer holds that key");
			owners.set(key, signer);
			signers.set(signer, { keys: [jwk], ...(storage === undefined ? {} : { storage }) });
		},
		revoke(signer) {
			signers.set(signer, "revoked");
		},
		answer({ method, path: asked, headers, body }) {
			if (asked !== path) return undefined;
			if (method !== "POST" || headers.authorization !== `Bearer ${credential}`) {
				return { status: 401 };
			}
			const named = askedIn(body);
			if (named?.issuer !== issuer) return { status: 400 };
			const held = signers.get(named.subject);
			if (held === undefined) return { status: 404 };
			return held === "revoked" ? { status: 410 } : { status: 200, json: held };
		},
	};
}
