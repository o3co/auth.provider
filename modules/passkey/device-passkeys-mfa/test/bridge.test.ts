import { type SecondFactorHolding, secondFactorHolding } from "@mod/device-passkeys";
import {
	assemble,
	contract,
	defineModule,
	isUnavailable,
	kernelConfig,
	Unavailable,
} from "@mod/kernel";
import { takesUnused } from "@mod/kernel/testing";
import { type FactorReading, factorReading } from "@mod/mfa-reading";
import { expect, it } from "vitest";
import bridge from "../src/module.ts";

const readings = contract<readonly SecondFactorHolding[]>("test.readings");

/** The bridge over a reading answering `answer`, with a probe reading the point. */
function composition(answer: () => Promise<boolean>) {
	const asked: unknown[] = [];
	const mfa = defineModule({ name: "scripted-mfa", replicaSafe: false, takes: [] }, (m) => [
		m.provide(factorReading).by(
			() =>
				({
					countingHeld: async (...given) => {
						asked.push(given);
						return answer();
					},
				}) as Partial<FactorReading> as FactorReading,
		),
	]);
	const probe = defineModule(
		{ name: "probe", replicaSafe: true, takes: [secondFactorHolding] },
		(m) => [m.provide(readings).by((c) => c.collect(secondFactorHolding))],
	);
	return { input: { modules: [mfa, bridge, probe], config: kernelConfig() }, asked };
}

async function reading(answer: () => Promise<boolean>) {
	const { input, asked } = composition(answer);
	const [given, ...more] = (await assemble(input)).get(readings);
	expect(more).toEqual([]);
	if (!given) throw new Error("no reading contributed");
	return { given, asked };
}

it("takes all it names", async () => {
	const { input } = composition(async () => false);
	expect((await takesUnused(input))["device-passkeys-mfa"]).toBeUndefined();
});

it("tells what mfa reads anew each time, asked as a binding", async () => {
	const answers = [true, false];
	const { given, asked } = await reading(async () => answers.shift() ?? false);
	expect(given.declaredBy).toBe("device-passkeys-mfa");
	expect(await given.held("ann")).toBe(true);
	expect(await given.held("ann")).toBe(false);
	expect(asked).toEqual([
		["ann", "binding"],
		["ann", "binding"],
	]);
});

it("is unavailable where mfa cannot tell, never none", async () => {
	const { given } = await reading(async () => {
		throw new Unavailable("mfa");
	});
	await expect(given.held("ann")).rejects.toSatisfy(isUnavailable);
});
