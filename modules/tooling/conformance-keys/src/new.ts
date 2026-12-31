import { onNew } from "@mod/conformance";
import { type KeysPart, keysArea } from "./area.ts";

function keysSection(part: KeysPart): Record<string, unknown> {
	const s = part.signing;
	const section: Record<string, unknown> = {};
	if (s) {
		section.signing =
			s.alg === "HS256"
				? { kid: s.kid, alg: s.alg, secret: s.secretHex }
				: { kid: s.kid, alg: s.alg, "private-key": s.privatePem };
	}
	if (part.previous) {
		section.previous = part.previous.map((p) => ({
			kid: p.kid,
			alg: p.alg,
			"public-key": p.publicPem,
			"expires-at": p.expiresAt,
		}));
	}
	if (part.rings) {
		section.rings = Object.fromEntries(
			Object.entries(part.rings).map(([name, r]) => [
				name,
				{ alg: r.alg, signing: { kid: r.kid, "private-key": r.privatePem } },
			]),
		);
	}
	if (part.unknownSetting) section["not-a-setting"] = 1;
	return section;
}

/**
 * oidc signs ID tokens with RS256 unless the operator writes another: a scene signing with another
 * key writes it, as that operator would, where oidc is composed.
 */
const idTokenAlgs = (part: KeysPart, modules: readonly string[]) => {
	const alg = part.signing?.alg;
	if (!modules.includes("@mod/oidc")) return {};
	const oidc = {
		...(alg === undefined || alg === "HS256" || alg === "RS256" ? {} : { "id-token-alg": alg }),
		...(part.idTokenAlgorithms ? { "id-token-algorithms": part.idTokenAlgorithms } : {}),
	};
	return Object.keys(oidc).length > 0 ? { oidc } : {};
};

/** What access tokens are signed with, where a scene says. */
const accessTokenAlgs = ({ accessTokens }: KeysPart) =>
	accessTokens
		? {
				tokens: {
					"access-token-alg": accessTokens.alg,
					...(accessTokens.alsoAccepted
						? {
								"access-token-also-accepted": accessTokens.alsoAccepted.map((one) => ({
									alg: one.alg,
									"expires-at": one.expiresAt,
								})),
							}
						: {}),
				},
			}
		: {};

// The keys a scene sets are the deployment's only ones: a pattern's app mixes none of its own in.
onNew(keysArea, (part, _scene, modules) => ({
	modules: ["@mod/keys"],
	whole: ["keys"],
	config: { keys: keysSection(part), ...idTokenAlgs(part, modules), ...accessTokenAlgs(part) },
	// ID tokens need an asymmetric key, so a deployment signing only with a shared secret has no oidc.
	...(part.signing?.alg === "HS256" ? { without: ["@mod/oidc"] } : {}),
}));
