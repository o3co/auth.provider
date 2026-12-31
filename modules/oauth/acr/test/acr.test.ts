import http from "@mod/http/module";
import { httpConfig } from "@mod/http/testing";
import httpServer from "@mod/http-server/module";
import { type MetadataItem, metadata } from "@mod/issuer";
import issuerModule from "@mod/issuer/module";
import { issuerConfig } from "@mod/issuer/testing";
import {
	assemble,
	BootRefused,
	contract,
	defineModule,
	kernelConfig,
	type Module,
} from "@mod/kernel";
import { quietRuntime, recordingLog, takesUnused } from "@mod/kernel/testing";
import { amrSources, returnPaths } from "@mod/login-gates";
import gatesModule from "@mod/login-gates/module";
import { sessionStandIn } from "@mod/session/testing";
import { subjectRevocationStandIn } from "@mod/subject-revocation/testing";
import { afterEach, expect, it } from "vitest";
import { acr, acrEntries, grantAmr } from "../src/contract.ts";
import acrModule from "../src/module.ts";
import { section } from "../src/section.ts";
import { acrConfig } from "../src/testing.ts";

const runtime = quietRuntime();
let stop = async () => {};
afterEach(() => stop());

const proving = (amr: string[]) =>
	defineModule({ name: "proving", replicaSafe: true, takes: [] }, (m) => [
		m.contribute(amrSources).by(() => ({ name: "proving", amr })),
	]);
const published = contract<readonly MetadataItem[]>("published");
const reader = defineModule({ name: "reader", replicaSafe: true, takes: [metadata] }, (m) => [
	m.provide(published).by((c) => c.collect(metadata)),
]);
const offering = (name: string, sets: string[][]) =>
	defineModule({ name: `offers-${name}`, replicaSafe: true, takes: [] }, (m) => [
		m.contribute(acrEntries).by(() => ({ acr: name, sets })),
	]);
const granting = (grant: string, sets: string[][]) =>
	defineModule({ name: `grants-${grant}`, replicaSafe: true, takes: [] }, (m) => [
		m.contribute(grantAmr).by(() => ({ grant, sets })),
	]);

/** The assembly the tests serve: http, issuer, login-gates and acr, with this table and these modules. */
const assembly = (values: Record<string, string[][]>, extra: Module[]) => ({
	modules: [
		http,
		httpServer,
		issuerModule,
		reader,
		sessionStandIn,
		subjectRevocationStandIn,
		gatesModule,
		acrModule,
		...extra,
	],
	config: {
		...kernelConfig(),
		...httpConfig(),
		...issuerConfig({ url: "https://as.example" }),
		...acrConfig(values),
	},
	runtime,
});

async function serve(values: Record<string, string[][]>, extra: Module[]) {
	const app = await assemble(assembly(values, extra));
	await app.start();
	stop = () => app.stop(1000);
	const listed = async () =>
		app.get(published).find((item) => item.name === "acr_values_supported")?.value;
	return { decided: app.get(acr), listed };
}

const table = {
	"urn:t:zz": [["pwd"]],
	"urn:t:aa": [["hwk"], ["pwd", "otp"]],
	"urn:t:both": [["pwd"]],
};
const offers = () => [
	proving(["pwd", "otp", "hwk"]),
	granting("urn:t:grant", [["pop"]]),
	offering("urn:t:offered", [["otp"]]),
	offering("urn:t:both", [["hwk"]]),
];

it("knows the asked acr the table holds, in the order asked, by exact name", async () => {
	const { decided } = await serve(table, offers());
	expect(decided.known("urn:t:none urn:t:aa urn:t:zz")).toEqual(["urn:t:aa", "urn:t:zz"]);
	expect(decided.known("URN:T:AA constructor toString __proto__")).toEqual([]);
});

it("knows an acr only by its own code points, compared one by one: none normalized, recomposed or of another case [oidc-core-14-a] [oidc-core-14-b] [oidc-core-14-c]", async () => {
	const { decided } = await serve({ "urn:t:café": [["pwd"]] }, offers());
	expect(decided.known("urn:t:café")).toEqual(["urn:t:café"]);
	// e and U+0301 is the same text to a reader, normalized, but other code points.
	expect(decided.known("urn:t:café urn:t:CAFÉ urn:t:caf")).toEqual([]);
});

it("meets the first known acr whose one set the session holds whole", async () => {
	const { decided } = await serve(table, offers());
	expect(decided.met(["urn:t:aa", "urn:t:zz"], ["pwd"])).toBe("urn:t:zz");
	expect(decided.met(["urn:t:aa", "urn:t:zz"], ["pwd", "otp"])).toBe("urn:t:aa");
	expect(decided.met(["urn:t:aa"], ["otp"])).toBeUndefined();
	expect(decided.met(["constructor"], ["pwd"])).toBeUndefined();
});

it("answers the session's current acr: the first in the table's order its amr meet, none where they meet none", async () => {
	const { decided } = await serve(table, offers());
	expect(decided.current(["pwd"])).toBe("urn:t:zz");
	expect(decided.current(["hwk"])).toBe("urn:t:aa");
	// The operator's sets for the same acr, then the offered entries after the operator's own.
	expect(decided.current(["otp"])).toBe("urn:t:offered");
	expect(decided.current(["mfa"])).toBeUndefined();
	await stop();
	expect((await serve({}, [])).decided.current(["pwd"])).toBeUndefined();
});

it("takes the operator's sets over an offered entry for the same acr", async () => {
	const { decided } = await serve(table, offers());
	expect(decided.met(decided.known("urn:t:both"), ["pwd"])).toBe("urn:t:both");
	expect(decided.met(decided.known("urn:t:both"), ["hwk"])).toBeUndefined();
});

it("lists the operator's acr in written order, then the offered ones, and nothing for an empty table", async () => {
	const { listed } = await serve(table, offers());
	expect(await listed()).toEqual(["urn:t:zz", "urn:t:aa", "urn:t:both", "urn:t:offered"]);
	await stop();
	expect(await (await serve({}, [])).listed()).toBeUndefined();
});

it("puts names that read as integers first, ascending, and warns at start where the table holds one beside another", async () => {
	const warned = async (values: Record<string, string[][]>) => {
		const logged = recordingLog();
		const app = await assemble({
			...assembly(values, [proving(["pwd", "otp"])]),
			runtime: quietRuntime({ log: logged.log }),
		});
		await app.start();
		stop = () => app.stop(1000);
		const order = app.get(published).find((item) => item.name === "acr_values_supported")?.value;
		const lines = logged.lines().filter((l) => l.event === "acr.values_order");
		await stop();
		return { order, current: app.get(acr).current(["pwd", "otp"]), lines };
	};
	// Written "urn:t:x", "2", "1", "0", as a configuration file holds them; an object reads the integers first.
	const mixed = await warned({
		"urn:t:x": [["pwd"]],
		"2": [["pwd", "otp"]],
		"1": [["pwd"]],
		"0": [["pwd"]],
	});
	expect(mixed.order).toEqual(["0", "1", "2", "urn:t:x"]);
	expect(mixed.current).toBe("0");
	expect(mixed.lines).toEqual([
		{ level: "warn", event: "acr.values_order", fields: { names: "0, 1, 2" } },
	]);
	// Names that do not read as integers keep the written order, and warn of nothing.
	const named = await warned({ "loa-2": [["pwd", "otp"]], "loa-1": [["pwd"]], "01": [["pwd"]] });
	expect(named.order).toEqual(["loa-2", "loa-1", "01"]);
	expect(named.current).toBe("loa-2");
	expect(named.lines).toEqual([]);
	// One entry alone has no order to lose.
	expect((await warned({ "1": [["pwd"]] })).lines).toEqual([]);
});

it("refuses to start with an acr no declared way of logging in and no grant can meet: a configured one at its key, an offered one by its name", async () => {
	const refusals = (run: Promise<unknown>) =>
		run.then(
			() => [],
			(error) => (error instanceof BootRefused ? error.refusals : []),
		);
	expect(await refusals(serve({ "urn:t:hard": [["hwk"]] }, [proving(["pwd"])]))).toEqual([
		{
			where: "acr.values.urn:t:hard",
			reason: "no declared way of logging in or grant can meet it",
		},
	]);
	// A module's own acr is no configured value: it is told by its name.
	expect(
		await refusals(serve({}, [proving(["pwd"]), offering("urn:t:offered", [["hwk"]])])),
	).toEqual([
		{
			where: "acr",
			reason:
				"an acr a module offers has no declared way of logging in or grant that can meet it: urn:t:offered",
		},
	]);
});

it("refuses to start with an offered entry whose sets are not each a non-empty set, in a non-empty list", async () => {
	for (const [name, sets] of Object.entries({ "an empty set": [[]], "no set": [] })) {
		const refused = await serve({}, [proving(["pwd"]), offering("urn:t:loose", sets)]).catch(
			(error) => error,
		);
		expect(refused, name).toBeInstanceOf(BootRefused);
		expect(JSON.stringify(refused.refusals), name).toMatch(/urn:t:loose/);
	}
});

it("starts with an acr one token of a grant can meet though no login can, and answers it by its name alone", async () => {
	const { decided, listed } = await serve(
		{ "urn:t:key": [["pop", "hwk"]], "urn:t:zz": [["pwd"]], "urn:t:pop": [["pop"]] },
		[proving(["pwd"]), granting("urn:t:grant", [["pop"], ["pop", "hwk"]])],
	);
	expect(decided.met(["urn:t:key"], ["pop", "hwk"])).toBe("urn:t:key");
	expect(decided.met(["urn:t:key", "urn:t:pop"], ["pop"])).toBe("urn:t:pop");
	// To a login it is as an acr the table does not name: not known, never current, not listed.
	expect(decided.known("urn:t:key urn:t:zz urn:t:pop")).toEqual(["urn:t:zz"]);
	expect(decided.current(["pop", "hwk"])).toBeUndefined();
	expect(await listed()).toEqual(["urn:t:zz"]);
});

it("keeps an acr a login can meet known, current and listed, whichever of its sets a grant alone meets", async () => {
	for (const sets of [
		[["pop", "hwk"], ["pwd"]],
		[["pwd"], ["pop", "hwk"]],
	]) {
		const { decided, listed } = await serve({ "urn:t:either": sets }, [
			proving(["pwd"]),
			granting("urn:t:grant", [["pop", "hwk"]]),
		]);
		expect(decided.known("urn:t:either")).toEqual(["urn:t:either"]);
		expect(decided.current(["pwd"])).toBe("urn:t:either");
		expect(decided.current(["pop", "hwk"])).toBe("urn:t:either");
		expect(await listed()).toEqual(["urn:t:either"]);
		await stop();
	}
});

it("lists its acr to a way of logging in that reads the metadata, where no grant contributes or one contributes none but empty sets", async () => {
	const reading = defineModule({ name: "reading", replicaSafe: true, takes: [metadata] }, (m) => [
		m.contribute(returnPaths).by(async (c) => {
			const names = (await c.collect(metadata)).map((item) => item.name);
			return { path: `/after/${names.includes("acr_values_supported")}` };
		}),
	]);
	for (const grants of [[], [granting("urn:t:grant", [])], [granting("urn:t:grant", [[]])]]) {
		const table = { "urn:t:zz": [["pwd"]] };
		const { listed } = await serve(table, [proving(["pwd"]), reading, ...grants]);
		expect(await listed()).toEqual(["urn:t:zz"]);
		await stop();
	}
});

it("lists nothing where grants alone can meet every acr", async () => {
	const { listed } = await serve({}, [
		proving(["pwd"]),
		offering("urn:t:key", [["hwk"]]),
		granting("urn:t:grant", [["hwk"]]),
	]);
	expect(await listed()).toBeUndefined();
});

it("refuses to start with an acr whose set no one login or grant can meet whole, whatever they hold between them", async () => {
	const refused = (extra: Module[]) =>
		serve({ "urn:t:split": [["pwd", "hwk"]] }, [proving(["pwd"]), ...extra]).then(
			() => "started",
			(error) => (error instanceof BootRefused ? error.refusals : error),
		);
	const unmet = [
		{
			where: "acr.values.urn:t:split",
			reason: "no declared way of logging in or grant can meet it",
		},
	];
	// A login's and a grant's, two grants', and two tokens of one grant.
	expect(await refused([granting("urn:t:a", [["pop", "hwk"]])])).toEqual(unmet);
	expect(await refused([granting("urn:t:a", [["pwd"]]), granting("urn:t:b", [["hwk"]])])).toEqual(
		unmet,
	);
	expect(await refused([granting("urn:t:a", [["pwd"], ["hwk"]])])).toEqual(unmet);
	expect(await refused([granting("urn:t:a", [])])).toEqual(unmet);
});

it("reads an empty table when the operator sets nothing", () => {
	expect(section.parse({})).toEqual({ values: {} });
});

it("takes all it names, with a table and with none, offered entries or not", async () => {
	for (const [values, extra] of [
		[table, offers()],
		[{}, []],
		[{}, offers()],
	] as const) {
		// Its own entry alone: another module's takes this composition leaves unused are its owner's to check.
		expect(
			(await takesUnused(assembly(values, [...extra])))["acr"],
			JSON.stringify(values),
		).toBeUndefined();
	}
});
