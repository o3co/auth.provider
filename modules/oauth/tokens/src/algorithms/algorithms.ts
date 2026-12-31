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
			/** The further algorithms still taken now. */
			readonly alsoAccepted: readonly AlsoAccepted[];
	  }
	| { readonly kind: "refused"; readonly setting: string; readonly reason: string };

const refused = (setting: keyof AlgorithmSettings, reason: string): Choice => ({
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
					alsoAccepted: [],
				};
	}
	const current = signing.algorithms();
	if (!current.includes(alg)) {
		return refused(
			"access-token-alg",
			`no current key signs with it: the rings of keys sign with ${current.join(", ")}`,
		);
	}
	const named = [alg, ...also.map((entry) => entry.alg)];
	if (new Set(named).size < named.length) {
		return refused("access-token-also-accepted", "names an algorithm twice, or access-token-alg's");
	}
	// Past its time or not, so whether boot is refused never hangs on the clock.
	const written = signing.writtenAlgorithms();
	const unwritten = named.filter((name) => !written.includes(name));
	if (unwritten.length > 0) {
		return refused(
			"access-token-also-accepted",
			`no key in keys has ${unwritten.join(", ")}: remove the entry with the key`,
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
		alsoAccepted: inForce(),
	};
}
