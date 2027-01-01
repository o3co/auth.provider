import { contract, extensionPoint } from "@mod/kernel";
import type { CeremonyRefusal, Credential } from "@mod/webauthn";

/**
 * Who asks for a challenge and redeems it: the calling module, by its own name, and an id of its own
 * (a client's, a browser's mark), never a subject's id: an assertion's challenge is kept where no
 * subject's data is. Two modules' ids never stand for each other.
 */
export interface Requester {
	readonly by: string;
	readonly id: string;
}

/**
 * Through whom a passkey was registered: the registering module, by its own name, and an id of its
 * own. Kept with the passkey as given, compared whole and never interpreted.
 */
export interface Registrar {
	readonly by: string;
	readonly id: string;
}

/** Assertions by the discoverable passkeys this package keeps. Throws Unavailable when the store cannot tell. */
export interface Passkeys {
	/**
	 * The same for everyone: reads nothing and lists no credential. Only `requester` redeems it.
	 * `asked` has the options require user verification, whatever the section says; whoever needs it
	 * still reads `userVerified` in the answer.
	 */
	challenge(
		requester: Requester,
		asked?: { readonly userVerification?: "required" },
	): Promise<{ readonly options: unknown }>;
	/** `requester` is who redeems: a challenge made for another is refused as `challenge`. */
	assert(
		response: unknown,
		requester: Requester,
	): Promise<
		| {
				readonly kind: "asserted";
				readonly subject: string;
				/** When the challenge was made, on `kernel`'s clock. */
				readonly challengedAt: number;
				readonly userVerified: boolean;
				readonly backupEligible: boolean;
				/** The challenge answered, and the passkey's credential id, both in canonical form. */
				readonly challenge: string;
				readonly credentialId: string;
				/** Through whom the passkey was registered; none where it was registered through none. */
				readonly registrar?: Registrar;
		  }
		| {
				readonly kind: "refused";
				readonly reason: CeremonyRefusal | "unknown-credential" | "no-user-handle" | "raced";
		  }
	>;
}

export const passkeys = contract<Passkeys>("passkeys.passkeys");

export type RegistrationRefusal =
	| CeremonyRefusal
	| "unreadable"
	| "no-challenge"
	| "conflict"
	| "full"
	/** The caller's check found a revocation since the challenge was made: nothing of it is kept. */
	| "revoked";

/** Passkeys for a subject the caller vouches for, each answering a challenge made for it, once. Throws Unavailable when the store cannot tell. */
export interface Registrations {
	/**
	 * Options for a new passkey of `subject`, excluding its own; its first options make its user
	 * handle. The challenge made for a `registrar` is redeemed with that one alone, and one made for
	 * none with none.
	 */
	creation(subject: string, registrar?: Registrar): Promise<{ readonly options: unknown }>;
	/**
	 * `admitted` is asked with when the challenge was made, before the passkey is written, then once
	 * again after it is written and listed: on `false` or a throw, nothing of it stays usable
	 * (`revoked`, or the throw passed on). `registrar` is the one its options were made for, or none as
	 * they were, kept with the passkey; any other is `no-challenge`.
	 */
	register(
		subject: string,
		response: unknown,
		nickname?: string,
		admitted?: (challengedAt: number) => Promise<boolean>,
		registrar?: Registrar,
	): Promise<
		| {
				readonly kind: "registered";
				readonly credential: Credential;
				/** When the challenge it answered was made, on `kernel`'s clock. */
				readonly challengedAt: number;
		  }
		| { readonly kind: "refused"; readonly reason: RegistrationRefusal }
	>;
	/** The subject's passkeys, as its holder lists them. */
	listed(subject: string): Promise<readonly RegisteredPasskey[]>;
	/** Names one of the subject's passkeys; none of them by that id is `unknown`. */
	renamed(subject: string, id: string, nickname: string): Promise<"renamed" | "unknown">;
	/** Ends one of the subject's passkeys: `removed` when this call ended it, `empty` when the subject holds none after. */
	removed(
		subject: string,
		id: string,
	): Promise<{ readonly removed: boolean; readonly empty: boolean }>;
}

/** A passkey as its holder lists it: no key or count. `at` is when it was registered, unknown for one kept before that was written. */
export interface RegisteredPasskey {
	readonly id: string;
	readonly nickname?: string;
	readonly transports?: readonly string[];
	readonly backupEligible: boolean;
	readonly backedUp: boolean;
	readonly at?: number;
}

export const registrations = contract<Registrations>("passkeys.registrations");

/** The read side of holding: whether subjects hold passkeys, settled with the witness composed. Throws Unavailable when the store or the witness cannot tell. */
export interface PasskeyHolding {
	/** Whether the subject holds a passkey; settled with the witness first, so a mark beside none is unavailable. */
	held(subject: string): Promise<boolean>;
	/** Whether a witness is composed, as read at boot. */
	readonly witnessed: boolean;
}

/** Any module may take it: it reads, and changes nothing but to bring a mark in line. */
export const passkeyHolding = contract<PasskeyHolding>("passkeys.holding");

/** The write side of holding: ends a subject's passkeys and settles its witness's mark. Throws Unavailable when the store or the witness cannot tell. */
export interface PasskeyClearing {
	/** Ends every passkey of the subject, and has its mark go: a reset's. */
	cleared(subject: string): Promise<{ readonly removed: number }>;
	/** Brings the witness's mark in line with the passkeys the subject holds. */
	settle(subject: string): Promise<void>;
}

/** Taken by the reset alone, as it can end every passkey a subject holds. */
export const passkeyClearing = contract<PasskeyClearing>("passkeys.clearing", {
	takenBy: ["passkey-reset"],
});

/**
 * Whether subjects hold passkeys, kept in line with the witness composed: both sides of holding.
 * @deprecated Use `PasskeyHolding` and `PasskeyClearing`; removed no earlier than 0.22.
 */
export interface PasskeyHolders extends PasskeyHolding, PasskeyClearing {}

/**
 * Taken by the modules that log in with passkeys and reset them, as it can end every passkey a subject holds.
 * @deprecated Read with `passkeyHolding`, clear with `passkeyClearing`; removed no earlier than 0.22.
 */
export const passkeyHolders = contract<PasskeyHolders>("passkeys.holders", {
	takenBy: ["login-passkey", "passkey-reset"],
});

/** What the subject holds as written, not judged against the witness: read anew each time. */
export interface PasskeyReading {
	/** `passkey` where its list names a passkey of the subject, `pending` where it names only pending ones, `none` where it names neither; unavailable where the store cannot tell. */
	writtenHolding(subject: string): Promise<"passkey" | "pending" | "none">;
}

/** Taken by the witnessing alone, for its backfill. */
export const passkeyReading = contract<PasskeyReading>("passkeys.reading", {
	takenBy: ["passkey-witnessing"],
});

/** Where a settle was asked, as an inconsistency found there is recorded. */
export type Asked = "held" | "registration" | "removal" | "reset" | "settle";

/**
 * What a subject holds after a write that emptied its list, read anew each time and writing
 * nothing: `passkey` or `pending` where its list names one of the subject's; `none` where the holder
 * is the one that write left, at its fence or later, and every listed record reads as none of the
 * subject's, the only answer under which the mark may go; `unsure` otherwise, which keeps the mark.
 */
export type AfterRemoval = "passkey" | "pending" | "none" | "unsure";

/** Who tells, apart from the store, that a subject holds a passkey: contributed by `passkey-witnessing` where a witness is composed. */
export interface PasskeyWitnessing {
	/** Brings the mark in line with what the subject holds, as `holds` reads it anew; answers whether it holds, as the read the mark agreed with saw it. */
	settle(subject: string, at: Asked, holds: () => Promise<boolean>): Promise<boolean>;
	/** After a write that emptied the list: the mark goes only where `after` answers none, and is set again where a passkey came meanwhile. */
	emptied(
		subject: string,
		at: Asked,
		after: () => Promise<AfterRemoval>,
		holds: () => Promise<boolean>,
	): Promise<void>;
}

/** At most one; with none, the store alone tells, and a passkey witness composed refuses boot. */
export const passkeyWitnessing = extensionPoint<PasskeyWitnessing>("passkeys.witnessing", {
	multiplicity: "many",
});

export * from "./store.ts";
