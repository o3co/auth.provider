import type { Registrar } from "./contract.ts";

/** A part of who a caller names; one that is no non-empty string is its caller's mistake, thrown. */
export function partOf(what: string, named: unknown, part: "by" | "id"): string {
	const value = (named as Partial<Record<"by" | "id", unknown>> | null)?.[part];
	if (typeof value !== "string" || value === "") {
		throw new TypeError(`a passkey ${what}'s ${part} must be a non-empty string`);
	}
	return value;
}

/** The registrar a caller gave, its two parts alone; none where it gave none. */
export const registrarOf = (given: Registrar | undefined): Registrar | undefined =>
	given === undefined
		? undefined
		: { by: partOf("registrar", given, "by"), id: partOf("registrar", given, "id") };

/** Whether both are the same registrar, or both none. */
export const sameRegistrar = (one: Registrar | undefined, other: Registrar | undefined) =>
	one?.by === other?.by && one?.id === other?.id;
