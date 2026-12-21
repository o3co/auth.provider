import { contract } from "@mod/kernel";
import type { Answer, AuthContext } from "@mod/session";

/** A session's entry: admitted, or short with the answer for the client, passed on unread. */
export type Admission =
	| { readonly kind: "admit" }
	| { readonly kind: "short"; readonly answer: Answer };

/** What a session's second factor stands for. */
export interface SecondFactors {
	/** Whether the session proved a second factor within `session`'s recent window; a recent sign-in never stands for one. */
	provenRecently(context: AuthContext): boolean;
	/**
	 * Whether a session may bind its subject a factor: a second factor proved recently, or a recent sign-in
	 * at a known time while no counting factor is held. `mfa` is asked first, every time.
	 */
	mayBind(context: AuthContext): Promise<Admission>;
}

export const secondFactors = contract<SecondFactors>("mfa-entry.second-factors");
