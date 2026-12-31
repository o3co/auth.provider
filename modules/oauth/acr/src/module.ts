import { metadata } from "@mod/issuer";
import { defineModule } from "@mod/kernel";
import { logins } from "@mod/login-gates";
import {
	type AcrEntry,
	type AmrSets,
	acr,
	acrEntries,
	type GrantAmr,
	grantAmr,
	isAmrSets,
} from "./contract.ts";
import { section } from "./section.ts";

type Table = Readonly<Record<string, AmrSets>>;

/** The operator's table in its written order, then the entries modules offer for acr it does not name. */
async function tableOf(c: {
	collect: (point: typeof acrEntries) => Promise<readonly AcrEntry[]>;
	section: { readonly values: Table };
}): Promise<Table> {
	const table: Record<string, AmrSets> = { ...c.section.values };
	for (const entry of await c.collect(acrEntries)) {
		if (!Object.hasOwn(table, entry.acr)) table[entry.acr] = entry.sets;
	}
	return table;
}

/** A name an object puts first, ascending, whatever order it was written in: one read as an array index. */
const indexLike = (name: string) => /^(?:0|[1-9]\d*)$/.test(name) && Number(name) < 2 ** 32 - 1;

/** The table's acr by who can meet each: a declared way of logging in, else a grant alone, else no one. */
function metBy(
	table: Table,
	provable: { achievable(set: readonly string[]): boolean },
	grants: readonly GrantAmr[],
) {
	// One token carries one contributed set: a set is met by it whole, never by two between them.
	const issued = grants.flatMap((g) => g.sets.map((set) => new Set(set)));
	const byGrant = (set: readonly string[]) =>
		issued.some((carried) => set.every((a) => carried.has(a)));
	const rows = Object.entries(table);
	const logins = rows.filter(([, sets]) => sets.some((set) => provable.achievable(set)));
	const names = new Set(logins.map(([name]) => name));
	const rest = rows.filter(([name]) => !names.has(name));
	return {
		/** In the table's order. */
		byLogin: [...names] as readonly string[],
		byNone: rest.filter(([, sets]) => !sets.some(byGrant)).map(([name]) => name),
	};
}

/**
 * The refusals of acr no declared way of logging in and no grant can meet: a configured one told by
 * its key, never in the text; the offered ones, a module's own names, in one.
 */
function refusalsFor(unmet: readonly string[], s: { readonly values: Table }) {
	const configured = unmet.filter((name) => Object.hasOwn(s.values, name));
	const offered = unmet.filter((name) => !Object.hasOwn(s.values, name));
	const refusals = configured.map((name) => ({
		where: `acr.values.${name}`,
		reason: "no declared way of logging in or grant can meet it",
	}));
	if (offered.length === 0) return refusals;
	const reason = `an acr a module offers has no declared way of logging in or grant that can meet it: ${offered.join(", ")}`;
	return [...refusals, { where: "acr", reason }];
}

export default defineModule(
	{ name: "acr", replicaSafe: true, section, takes: [acrEntries, grantAmr, logins] },
	(m) => [
		m.provide(acr).by(async (c) => {
			const loose = (await c.collect(acrEntries)).filter((entry) => !isAmrSets(entry.sets));
			if (loose.length > 0) {
				const names = loose.map((entry) => entry.acr).join(", ");
				return c.refuse(
					"acr",
					`acr offered with sets that are not non-empty sets in a non-empty list: ${names}`,
				);
			}
			const table = await tableOf(c);
			// Taken whatever the table holds: login-gates is composed wherever acr is (its dependency).
			const { byLogin, byNone } = metBy(table, await c.get(logins), await c.collect(grantAmr));
			if (byNone.length > 0) return c.refuseAll(refusalsFor(byNone, c.section));
			// The configuration is read as an object, which puts index-like names first: their written order is lost.
			const written = Object.keys(c.section.values);
			const reordered = written.filter(indexLike);
			if (written.length > 1 && reordered.length > 0) {
				c.log.warn("acr.values_order", { names: reordered.join(", ") });
			}
			/** The first of these acr, in their order, whose one set the amr hold whole. */
			const firstMet = (names: readonly string[], amr: readonly string[]) => {
				const held = new Set(amr);
				const meets = (name: string) =>
					Object.hasOwn(table, name) && table[name]?.some((set) => set.every((a) => held.has(a)));
				return names.find(meets);
			};
			return {
				// What a grant alone can meet is no login's to reach: a step-up asked for it would never end.
				known: (asked) => asked.split(" ").filter((name) => byLogin.includes(name)),
				met: firstMet,
				current: (amr) => firstMet(byLogin, amr),
			};
		}),
		m.contribute(metadata).by(async (c) => {
			const [table, grants] = [await tableOf(c), await c.collect(grantAmr)];
			// Boot refuses what no login or grant can meet, so with no grant's set every acr is a login's,
			// and `logins` is not asked: a way of logging in may then read the metadata itself.
			const known = grants.some((g) => g.sets.some((set) => set.length > 0))
				? metBy(table, await c.get(logins), grants).byLogin
				: Object.keys(table);
			return { name: "acr_values_supported", value: known.length > 0 ? known : undefined };
		}),
	],
);
