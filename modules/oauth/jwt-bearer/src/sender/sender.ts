import type { GrantInput } from "@mod/grants";
import type { BuildContext, Refusal } from "@mod/kernel";
import { type SenderBindings, senderBinding } from "@mod/sender-binding";
import { type SignerKeys, signerKeys } from "../contract.ts";
import type { IssuerEntry } from "../issuers/issuers.ts";
import { eachSignersOwn } from "../signers.ts";

/** What tells whether a request bringing an entry's assertion is its signer's. */
export interface Senders {
	/** Whether an entry's assertion is refused to a request: it asks for its signer's key, and none of these is proved. */
	refuses(
		entry: IssuerEntry,
		thumbprints: readonly string[],
		binding: GrantInput["binding"],
	): boolean;
	/**
	 * The place of an entry that asks for none though its signers' keys are their own, where a request
	 * taken by it proves none of these; none otherwise.
	 */
	unprovedAt(
		entry: IssuerEntry,
		thumbprints: readonly string[],
		binding: GrantInput["binding"],
	): string | undefined;
}

export type SendersRead =
	| { readonly kind: "senders"; readonly senders: Senders; readonly anySender: readonly string[] }
	| { readonly kind: "refused"; readonly refusals: readonly Refusal[] };

const placeOf = (at: number) => `jwt-bearer.issuers.${at}`;

const asks = (entry: IssuerEntry) => entry["sender-proves-signer-key"] === true;

/** The refusal of an entry that could ask for its signer's key and does not say whether it does. */
const unsaid =
	"required, its keys being each signer's own: true takes an assertion only from a request proving a key of its signer, false from any";

/**
 * Whether an entry as written may have signers whose keys are their own, so that what a request
 * proves is read for it: not one of keys the issuer signs with for all, nor an ID-JAG's.
 */
const mayBeOwn = (entry: IssuerEntry) =>
	entry.profile === "rfc7523" &&
	(entry["subject-is-key-thumbprint"] || !("keys" in entry || "jwks-uri" in entry));

export function sendersWith(p: {
	readonly issuers: readonly IssuerEntry[];
	readonly contributed: readonly SignerKeys[];
	/** None where no entry's signers may have keys of their own. */
	readonly bindings: Pick<SenderBindings, "provesKey" | "provesKeys"> | undefined;
}): SendersRead {
	const contributed = new Map(p.contributed.map((keys) => [keys.issuer, keys]));
	const refusals: Refusal[] = [];
	const anySender = new Map<string, string>();
	for (const [at, entry] of p.issuers.entries()) {
		const where = `${placeOf(at)}.sender-proves-signer-key`;
		const own = eachSignersOwn(entry["subject-is-key-thumbprint"], contributed.get(entry.issuer));
		if (!asks(entry)) {
			if (!own || !mayBeOwn(entry)) continue;
			if (entry["sender-proves-signer-key"] === undefined) refusals.push({ where, reason: unsaid });
			else anySender.set(entry.issuer, placeOf(at));
		} else if (!own) {
			refusals.push({ where, reason: "its keys are not told to be each signer's own" });
		} else if (p.bindings?.provesKeys() !== true) {
			refusals.push({ where, reason: "no binding kind composed proves a key, as dpop's does" });
		}
	}
	if (refusals.length > 0) return { kind: "refused", refusals };
	const proved = (thumbprints: readonly string[], binding: GrantInput["binding"]) =>
		thumbprints.some((thumbprint) => p.bindings?.provesKey(binding, thumbprint) === true);
	return {
		kind: "senders",
		senders: {
			refuses: (entry, thumbprints, binding) => asks(entry) && !proved(thumbprints, binding),
			unprovedAt: (entry, thumbprints, binding) =>
				proved(thumbprints, binding) ? undefined : anySender.get(entry.issuer),
		},
		anySender: [...anySender.values()],
	};
}

/** What `sendersIn` takes past the package's own: sender binding, where an entry may need it read. */
export const sendersTakes = (issuers: readonly IssuerEntry[]) =>
	issuers.some(mayBeOwn) ? [senderBinding] : [];

/** The senders over the assembly's keys and bindings; each entry taking any sender warned of, by place. */
export async function sendersIn(
	c: Pick<BuildContext<unknown>, "get" | "collect" | "log">,
	issuers: readonly IssuerEntry[],
): Promise<SendersRead> {
	const read = sendersWith({
		issuers,
		contributed: await c.collect(signerKeys),
		bindings: issuers.some(mayBeOwn) ? await c.get(senderBinding) : undefined,
	});
	if (read.kind === "senders")
		for (const key of read.anySender) c.log.warn("jwt-bearer.any_sender", { key });
	return read;
}
