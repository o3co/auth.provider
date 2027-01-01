import { secondFactorHolding } from "@mod/device-passkeys";
import { defineModule } from "@mod/kernel";
import { factorReading } from "@mod/mfa-reading";

const name = "device-passkeys-mfa";

export default defineModule({ name, replicaSafe: true, takes: [factorReading] }, (m) => [
	m.contribute(secondFactorHolding).by(async (c) => {
		const factors = await c.get(factorReading);
		return {
			declaredBy: name,
			// Asked as a binding's: a passkey registered or removed changes what a login can prove.
			held: (subject) => factors.countingHeld(subject, "binding"),
		};
	}),
]);
