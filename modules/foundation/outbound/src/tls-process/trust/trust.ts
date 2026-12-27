import { getCACertificates } from "node:tls";

/** What this process trusts: node's own default, OpenSSL's store by flag, or the authorities listed. */
export type Trust = "default" | "openssl-store" | readonly string[];

/** Whether a flag chose OpenSSL's store, on the command line or in `NODE_OPTIONS`. */
const storeFlag = () =>
	[...process.execArgv, ...(process.env.NODE_OPTIONS ?? "").split(/\s+/)].some((one) =>
		/^--use[-_]openssl[-_]ca$/.test(one),
	);

/** Node names none of OpenSSL's store, nor says that it was built to use it: the helper, this same node, then trusts by itself. */
export const trustedHere = (flagged = storeFlag()): Trust => {
	const now = new Set(getCACertificates("default"));
	const extra = getCACertificates("extra");
	const known = [...getCACertificates("bundled"), ...extra];
	if (flagged && [...now].every((one) => extra.includes(one))) return "openssl-store";
	const asStarted =
		known.every((one) => now.has(one)) && [...now].every((one) => known.includes(one));
	return asStarted ? "default" : [...now];
};
