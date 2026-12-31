import type { AccessTokenSigning } from "@mod/keys";

/** A further algorithm access tokens are taken in, until its time. */
interface AlsoAccepted {
	readonly alg: string;
	readonly "expires-at": string;
}
/** The section's settings that choose the algorithms. */
export interface AlgorithmSettings {
	readonly "access-token-alg"?: string | undefined;
	readonly "access-token-also-accepted": readonly AlsoAccepted[];
}
/** Signing and verifying access tokens with the choice made. */
export interface ChosenSigning {
	sign(claims: Readonly<Record<string, unknown>>): ReturnType<AccessTokenSigning["sign"]>;
	verify(token: string): ReturnType<AccessTokenSigning["verify"]>;
}
type Choice =
	| {
			readonly kind: "chosen";
			readonly signing: ChosenSigning;
			/** The further algorithms taken at the time it is asked. */
			alsoAccepted(): readonly AlsoAccepted[];
	  }
	| { readonly kind: "refused"; readonly setting: string; readonly reason: string };

const refused = (setting: string, reason: string): Choice => ({
	kind: "refused",
	setting,
	reason,
});

/** The settings' choice over `keys`' signing, or why no key can hold them. */
export function chosenBy(
	settings: AlgorithmSettings,
	signing: AccessTokenSigning,
	now: () => number,
): Choice {
	const alg = settings["access-token-alg"];
	const also = settings["access-token-also-accepted"];
	if (alg === undefined) {
		return also.length > 0
			? refused("access-token-also-accepted", "needs access-token-alg beside it")
			: {
					kind: "chosen",
					signing: {
						sign: (claims) => signing.sign(claims),
						verify: (token) => signing.verify(token),
					},
					alsoAccepted: () => [],
				};
	}
	// The reasons name settings alone: a refusal holds no configuration value.
	if (!signing.algorithms().includes(alg)) {
		return refused(
			"access-token-alg",
			"neither keys.signing nor the signing key of any of keys.rings has this algorithm",
		);
	}
	const named = [alg, ...also.map((entry) => entry.alg)];
	if (new Set(named).size < named.length) {
		return refused("access-token-also-accepted", "names an algorithm twice, or access-token-alg's");
	}
	// Past its time or not, so whether boot is refused never hangs on the clock.
	const written = signing.writtenAlgorithms();
	const unwritten = also.findIndex((entry) => !written.includes(entry.alg));
	if (unwritten !== -1) {
		return refused(
			`access-token-also-accepted.${unwritten}.alg`,
			"no key written in keys has this algorithm: remove the entry where its key is gone",
		);
	}
	const inForce = () => also.filter((entry) => now() < Date.parse(entry["expires-at"]));
	return {
		kind: "chosen",
		signing: {
			sign: (claims) => signing.sign(claims, { algorithm: alg }),
			verify: (token) =>
				signing.verify(token, { algorithms: [alg, ...inForce().map((entry) => entry.alg)] }),
		},
		alsoAccepted: inForce,
	};
}
