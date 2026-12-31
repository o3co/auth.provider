import { type Acr, acr, type GrantAmr } from "@mod/acr";
import type { GrantInput } from "@mod/grants";
import type { BuildContext } from "@mod/kernel";
import { passkeyAmr, passkeyEvidence, webauthnGrantType } from "../contract.ts";
import type { Settings } from "../section.ts";

/** The acr a token of these amr carries, if any. */
export type AcrOf = (amr: readonly string[]) => string | undefined;

/** Reads what acr a request asks for: what each token of it would carry, or that the member is mistyped. */
export type Asking = (value: GrantInput["value"]) => AcrOf | "mistyped";

/** What this module takes with `acr-values` on, and with it off. */
export const answeringTakes = (s: Settings) => (s["acr-values"] ? [acr] : []);

/** The asking over `acr`'s table; with none, one that reads nothing. */
export const askingWith = (table: Acr | undefined): Asking => {
	if (table === undefined) return () => () => undefined;
	return (value) => {
		const asked = value("acr_values") ?? undefined;
		if (asked === undefined) return () => undefined;
		if (typeof asked !== "string") return "mistyped";
		// Asked voluntarily and not met, the current acr instead (OpenID Connect Core §5.5.1.1).
		return (amr) => table.met(asked.split(" "), amr) ?? table.current(amr);
	};
};

/** The asking the package's `acr-values` sets. */
export const askingIn = async (c: BuildContext<Settings>): Promise<Asking> =>
	askingWith(c.section["acr-values"] ? await c.get(acr) : undefined);

/** The amr the grant's tokens can carry, for `acr`: no set, and no evidence asked for, where it answers none. */
export const grantAmrIn = async (c: BuildContext<Settings>): Promise<GrantAmr> => {
	const grant = webauthnGrantType;
	if (!c.section["acr-values"]) return { grant, sets: [] };
	const added = (await c.collect(passkeyEvidence)).flatMap((evidence) => evidence.adds);
	const proved = added.length > 0 ? [[...passkeyAmr, ...added]] : [];
	return { grant, sets: [passkeyAmr, ...proved] };
};
