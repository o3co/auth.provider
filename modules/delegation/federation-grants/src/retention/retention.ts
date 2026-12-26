import { type BuildContext, contract, type Log } from "@mod/kernel";
import { type Grant, type Judge, withoutCredentials } from "../grant/grant.ts";
import { shared } from "../grant/shared.ts";
import type { Settings } from "../section.ts";
import { type SubjectGrants, subjectGrants } from "../store.ts";

/** Takes a grant off its subject's listing; a failed write is logged and passed, as a listing's is. */
export function unlistingWith(subjects: SubjectGrants, log: Log) {
	return async (grant: Grant) => {
		try {
			await subjects.remove(grant.subject, grant.id);
		} catch (error) {
			const kind = error instanceof Error ? error.name : typeof error;
			log.warn("federation-grants.listing_failed", { kind });
		}
	};
}

export type Unlisting = ReturnType<typeof unlistingWith>;

/**
 * A grant revoked for `reason` at `now`, without its credentials, and how long its record is then
 * kept past the earlier of the revocation and its end: `retentionMs` once connected; never connected,
 * its connection time as its record holds it (lodged to its intent's end), so a revocation never keeps
 * it longer than its lodging did, nor one revoked past its end longer for it.
 */
export function revocationWith(judge: Judge, retentionMs: number) {
	return (grant: Grant, reason: "client" | "backstop", now: number) => {
		const connected = judge.endOf(grant);
		const end = connected ?? grant.intent?.endsAt ?? grant.createdAt;
		const keptMs = connected === undefined ? end - grant.createdAt : retentionMs;
		const revoked: Grant = { ...withoutCredentials(grant), status: "revoked", reason };
		return { grant: revoked, lifetimeMs: Math.max(1, Math.min(now, end) + keptMs - now) };
	};
}

export type Revocation = ReturnType<typeof revocationWith>;

/** The revoked rewrite and the unlisting, built once over the shared parts. */
export const retention = contract<{
	readonly revocation: Revocation;
	readonly unlisted: Unlisting;
}>("federation-grants.retention");

/** What `retentionOver` takes besides the shared parts. */
export const retentionTakes = [subjectGrants] as const;

/** The revocation over the shared judge and the section's `retention`, and the unlisting over the listing. */
export async function retentionOver(c: BuildContext<Settings>) {
	const { judge } = await c.get(shared);
	return {
		revocation: revocationWith(judge, c.section.retention * 1000),
		unlisted: unlistingWith(await c.get(subjectGrants), c.log),
	};
}
