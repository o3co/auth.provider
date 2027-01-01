import { type NewPart, onNew, type PatternPart } from "@mod/conformance";
import { bindingProofUnasked } from "@mod/conformance-second-factor";
import { type PasskeyPart, passkeyArea } from "./area.ts";
import { witnessLedger } from "./ledger.ts";

/** passkey-witness-http pointed at the scene's ledger, which outbound reaches at loopback over plain http. */
const witnessAt = (section: Readonly<Record<string, unknown>>) => {
	const at = new URL(String(section["read-url"]));
	return {
		"passkey-witness-http": section,
		outbound: { allow: [at.hostname], "plain-loopback": [at.host] },
	};
};

const setUp = (part: PasskeyPart): NewPart => ({
	modules: [
		"@mod/webauthn",
		"@mod/passkeys",
		"@mod/passkey-registration",
		...(part.login ? ["@mod/webauthn-login"] : []),
		...(part.device ? ["@mod/device-passkeys"] : []),
		...(part.secondFactor ? ["@mod/mfa-webauthn"] : []),
		...(part.session ? ["@mod/login-passkey"] : []),
		...(part.session?.witness ? ["@mod/passkey-witness-http", "@mod/passkey-witnessing"] : []),
	],
	store: "volatile",
	config: {
		webauthn: {
			"rp-id": part.rpId,
			"rp-name": "Conformance",
			origins: [...part.origins],
			...(part.topOrigins ? { "top-origins": [...part.topOrigins] } : {}),
			...(part.challengeSeconds ? { "challenge-lifetime": `${part.challengeSeconds}s` } : {}),
		},
		passkeys: {
			...(part.userVerification ? { "user-verification": part.userVerification } : {}),
			...(part.maxCredentials ? { "max-credentials": part.maxCredentials } : {}),
		},
		...(part.session
			? {
					"login-passkey": {
						...(part.session.attempts ? { attempts: part.session.attempts } : {}),
						...(part.session.windowSeconds ? { window: `${part.session.windowSeconds}s` } : {}),
						...(part.session.countsAsMfa === undefined
							? {}
							: { "counts-as-mfa": part.session.countsAsMfa }),
						...(part.session.password ? { password: part.session.password } : {}),
					},
					...(part.session.witness ? witnessAt(part.session.witness) : {}),
				}
			: {}),
		...(part.login
			? {
					"webauthn-login": {
						requests: part.login.requests,
						window: `${part.login.windowSeconds}s`,
						...(part.login.acrValues ? { "acr-values": true } : {}),
					},
				}
			: {}),
		...(part.device
			? {
					"device-passkeys": {
						issuers: [part.device.issuer],
						...(part.device.secondFactors ? { "second-factors": part.device.secondFactors } : {}),
						...(part.device.verifiedUser === undefined
							? {}
							: { "hwk-requires-user-verification": part.device.verifiedUser }),
					},
					...(part.device.credential
						? { "signer-keys-http": { credential: part.device.credential } }
						: {}),
				}
			: {}),
	},
});

const noSessionLogin = "a passkey login into a browser session, which the app does not compose";
const noDevices = "a device's key beside a passkey, which the app does not take";
const unvouched =
	"a grant without a session on an app with a user ledger and verified-email: no source can vouch for the subject's email";

export function onPattern(part: PasskeyPart, _: unknown, modules: readonly string[]): PatternPart {
	if (part.login && ["@mod/users-http", "@mod/verified-email"].every((m) => modules.includes(m))) {
		return { leaveOut: unvouched };
	}
	if (part.session && !modules.includes("@mod/login-passkey")) return { leaveOut: noSessionLogin };
	if (part.device && !modules.includes("@mod/device-passkeys")) return { leaveOut: noDevices };
	const own = setUp(part);
	// The scenes register from a session signed in by password alone, which holds only where no
	// proof may be asked before a first binding, as in the area's own run: the second-factor area
	// gives the sections for that.
	const set = { ...own, config: { ...own.config, ...bindingProofUnasked(modules) } };
	// An app keeping passkeys' witness at a ledger asks it at each registration: a fake ledger keeps it.
	if (!modules.includes("@mod/passkey-witness-http")) return set;
	return { ...set, whole: [...(set.whole ?? []), "passkey-witness-http"], party: witnessLedger };
}

onNew(passkeyArea, setUp, onPattern);
