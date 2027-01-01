import type { Refusal } from "@mod/kernel";
import type { SecondFactorHolding } from "./contract.ts";
import type { Settings } from "./section.ts";

const where = "device-passkeys.second-factors";

/** The refusals of boot where what the section says of second factors and who reads them do not agree. */
export function secondFactorRefusals(
	readings: readonly SecondFactorHolding[],
	stated: Settings["second-factors"],
): readonly Refusal[] {
	const by = readings.map(({ declaredBy }) => declaredBy).join(", ");
	if (stated === "none") {
		if (readings.length === 0) return [];
		const reason = `the section says the app keeps no second factors, yet a contributed reading tells who holds one, by: ${by}`;
		return [{ where, reason }];
	}
	if (readings.length === 1) return [];
	const reason =
		readings.length > 1
			? `more than one reading tells who holds a second factor, by: ${by}`
			: "no reading tells who holds a second factor: compose device-passkeys-mfa beside mfa, or write none where the app keeps no second factors";
	return [{ where, reason }];
}
