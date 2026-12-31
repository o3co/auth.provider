import { contract, extensionPoint } from "@mod/kernel";
import { z } from "zod";

/** The amr sets that meet an acr: a session holding all of any one set meets it. */
export type AmrSets = readonly (readonly string[])[];

/**
 * The one rule for amr sets, the operator's and the offered alike: non-empty sets in a non-empty list.
 * @deprecated The schema behind `isAmrSets`; use `isAmrSets`. A later release removes it.
 */
export const amrSetsShape = z.array(z.array(z.string()).min(1)).min(1);

export const isAmrSets = (sets: unknown): sets is AmrSets => amrSetsShape.safeParse(sets).success;

/** An acr the deployment offers by itself; the operator's table wins for the same acr. */
export interface AcrEntry {
	readonly acr: string;
	readonly sets: AmrSets;
}

export const acrEntries = extensionPoint<AcrEntry>("acr.entries", {
	multiplicity: "keyed",
	keyOf: (entry) => entry.acr,
});

/**
 * What a grant's tokens can say: one amr set for each kind of token, all of it carried at once. An
 * empty set meets no acr, and a grant with no other is as one that contributes nothing.
 */
export interface GrantAmr {
	readonly grant: string;
	readonly sets: readonly (readonly string[])[];
}

/** By the grants that answer an acr: with it, the table may name one no login can meet. */
export const grantAmr = extensionPoint<GrantAmr>("acr.grant-amr", {
	multiplicity: "keyed",
	keyOf: (contributed) => contributed.grant,
});

/** Decisions on the acr a request asks for; the table stays here. */
export interface Acr {
	/** The acr the table names, and a login can meet, among `asked`, the request's space-separated acr_values, in the order asked. */
	known(asked: string): readonly string[];
	/** The first of these acr the amr meet, if any; one only a grant can meet too. */
	met(asked: readonly string[], amr: readonly string[]): string | undefined;
	/** The current acr: the first in the table's order that a login can meet and the amr meet, if any. */
	current(amr: readonly string[]): string | undefined;
}

export const acr = contract<Acr>("acr");
