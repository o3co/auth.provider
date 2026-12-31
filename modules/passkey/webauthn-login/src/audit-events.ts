import { auditEvents } from "@mod/audit";

export default auditEvents({
	"passkey.login.refused": {
		attributes: ["client", "reason"],
		when: "a passkey login is refused, with why (`reason`, a kind from a fixed list: a refusal of `passkeys`, `authentication_revoked`, `unknown_user` or `evidence_refused`, whose own why the contributing module records)",
	},
});
