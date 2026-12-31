import { auditEvents } from "@mod/audit";

/** What device-passkeys records; a passkey's id, the proof and the signer's name are never held. */
export default auditEvents({
	"device_passkey.login": {
		attributes: ["client", "entry", "result"],
		when: "the device proof beside a passkey login, by the event's subject, holds, before its token is issued: `entry` is the issuer of the device's key; `result` is `bound` where `hwk` is added, or why not: `not_bound` (the passkey was not registered on that device), `not_hardware` or `not_verified`",
	},
	"device_passkey.login.refused": {
		attributes: ["client", "reason"],
		when: "the device proof beside a passkey login does not hold, and the login is refused: `reason` is `unbound` (the request proves no key), `malformed`, `untrusted_device`, `another_use` or `another_subject`",
	},
});
