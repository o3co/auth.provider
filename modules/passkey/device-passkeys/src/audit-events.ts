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
	"device_passkey.registered": {
		attributes: ["entry", "device", "first", "source"],
		when: "a passkey is registered from a device-ID sign-in, for the event's subject: `entry` is the issuer of the device's key, `device` a digest naming the device; `first` is `true` where the subject held no other passkey when this one was sent in, so of two sent in at once both may say so",
	},
	"device_passkey.registration.unsure": {
		attributes: ["entry", "device", "source"],
		when: "a registration from a device fails after its passkey was written and admitted: it may be usable, by the event's subject, and the answer did not say so",
	},
	"device_passkey.registration.refused": {
		attributes: ["reason", "source"],
		when: "a registration from a device is refused, for the event's subject where the proof told one: `reason` is `malformed`, `untrusted_device` or `another_use` (the device proof), `second_factor_held`, `passkey_refused` (the assertion or the new passkey), `another_subject` or `user_not_verified` (the assertion), `revoked`, `conflict` or `full`",
	},
	"device_passkey.removed": {
		attributes: ["entry", "device", "source"],
		when: "a passkey of the event's subject is ended, asserted beside a device's proof: `entry` is the issuer of the device's key, `device` a digest naming the device",
	},
	"device_passkey.removal.unsure": {
		attributes: ["entry", "device", "source"],
		when: "a removal from a device fails as the passkey is ended: it may be ended, and the answer did not say so",
	},
	"device_passkey.removal.refused": {
		attributes: ["reason", "source"],
		when: "a removal from a device is refused, for the event's subject where the proof told one: `reason` is `malformed`, `untrusted_device` or `another_use` (the device proof), `second_factor_held`, `passkey_refused` (the assertion, or a passkey ended meanwhile), `another_subject` or `user_not_verified` (the assertion), or `revoked`",
	},
});
