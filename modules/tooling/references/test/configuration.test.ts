import { readFileSync } from "node:fs";
import { expect, it, vi } from "vitest";
import {
	clientSectionsOf,
	describedOf,
	idpTypesOf,
	itemRowsOf,
	type JsonSchema,
	referenceConfOf,
	referenceFile,
	referenceOf,
	rowsOf,
	sectionsIn,
	unfixedKeys,
} from "../src/configuration.ts";
import { packages, root } from "./root.ts";

// These tests read the whole workspace, which is slow when the machine is busy.
vi.setConfig({ testTimeout: 60_000 });

it("describes each key by its schema: type and bounds, default, whether required, and the example's value and variable", () => {
	const schema = {
		type: "object",
		required: ["url", "mode"],
		properties: {
			url: { type: "string", description: "Where it sends." },
			mode: { enum: ["a", "b"], default: "a" },
			size: { type: "integer", minimum: 1, maximum: 10, default: 5 },
			hosts: { type: "array", items: { type: "string" } },
			retry: { type: "object", properties: { "max-ms": { type: "number" } } },
		},
	};
	const at = (key: string) =>
		key === "s.url" ? { env: "S_URL", example: "https://x.invalid" } : {};
	expect(rowsOf(schema, ["s"], at)).toEqual([
		{
			key: "s.url",
			type: "string",
			required: true,
			env: "S_URL",
			example: "https://x.invalid",
			description: "Where it sends.",
		},
		{ key: "s.mode", type: "a | b", default: "a", required: false },
		{ key: "s.size", type: "integer (1–10)", default: 5, required: false },
		{ key: "s.hosts", type: "list of string", required: false },
		{ key: "s.retry.max-ms", type: "number", required: false, within: "s.retry" },
	]);
	expect(
		referenceOf([{ section: "s", owner: "@mod/s", rows: rowsOf(schema, ["s"], at) }]),
	).toContain("| `s.mode` | a \\| b | `a` |  |  |  |  |");
});

it("writes an example of several lines on one line of its table, as JSON writes it", () => {
	const at = () => ({ example: "-----BEGIN KEY-----\nREPLACE-KEY\n-----END KEY-----" });
	const rows = rowsOf({ type: "object", properties: { pem: { type: "string" } } }, ["s"], at);
	const line = referenceOf([{ section: "s", owner: "@mod/s", rows }])
		.split("\n")
		.find((l) => l.startsWith("| `s.pem`"));
	expect(line).toContain('`"-----BEGIN KEY-----\\nREPLACE-KEY\\n-----END KEY-----"`');
});

it("requires a key inside an optional object only once the object is set, and holds its default only then", () => {
	const key = {
		type: "object",
		required: ["id"],
		properties: { id: { type: "string" }, alg: { type: "string", default: "a" } },
	};
	const schema = {
		type: "object",
		required: ["current"],
		properties: { current: key, next: key, kept: { ...key, default: {} } },
	};
	const rows = rowsOf(schema, ["k"], () => ({}));
	expect(rows).toEqual([
		{ key: "k.current.id", type: "string", required: true },
		{ key: "k.current.alg", type: "string", default: "a", required: false },
		{ key: "k.next.id", type: "string", required: true, within: "k.next" },
		{ key: "k.next.alg", type: "string", default: "a", required: false, within: "k.next" },
		{ key: "k.kept.id", type: "string", required: false },
		{ key: "k.kept.alg", type: "string", default: "a", required: false },
	]);
	const table = referenceOf([{ section: "k", owner: "@mod/k", rows }]);
	expect(table).toContain("| `k.current.id` | string |  | yes |");
	expect(table).toContain("| `k.next.id` | string |  | when `k.next` is set |");
	expect(table).toContain("| `k.next.alg` | string | `a` when `k.next` is set |  |");
});

it("shows a nested object's own description before its first key, in the table and the HOCON, nested ones too", () => {
	const schema = {
		type: "object",
		properties: {
			caps: {
				type: "object",
				description: "What every cap holds to.",
				default: {},
				properties: {
					size: { type: "integer", default: 1 },
					inner: {
						type: "object",
						description: "Deeper.",
						default: {},
						properties: { depth: { type: "integer", default: 2 } },
					},
				},
			},
			plain: { type: "object", properties: { n: { type: "integer", default: 3 } } },
		},
	};
	const objects = describedOf(schema, ["k"]);
	expect(objects).toEqual([
		{ key: "k.caps", description: "What every cap holds to." },
		{ key: "k.caps.inner", description: "Deeper." },
	]);
	const rows = rowsOf(schema, ["k"], () => ({}));
	const section = { section: "k", owner: "@mod/k", rows, objects };
	const table = referenceOf([section]).split("\n");
	const at = (start: string) => table.findIndex((line) => line.startsWith(start));
	expect(table[at("| `k.caps` |")]).toBe(
		"| `k.caps` | object |  |  |  |  | What every cap holds to. |",
	);
	expect(at("| `k.caps` |")).toBe(at("| `k.caps.size` |") - 1);
	expect(at("| `k.caps.inner` |")).toBe(at("| `k.caps.inner.depth` |") - 1);
	expect(at("| `k.plain` |")).toBe(-1);
	const conf = referenceConfOf(section).split("\n");
	expect(conf.indexOf("\t# caps: What every cap holds to.")).toBe(
		conf.indexOf("\tcaps.size = 1") - 1,
	);
	expect(conf.indexOf("\t# caps.inner: Deeper.")).toBe(conf.indexOf("\tcaps.inner.depth = 2") - 1);
});

it("holds a key nested in an optional object to the nearest optional object, a list of objects kept as one row", () => {
	const object = (properties: Record<string, JsonSchema>, required: string[] = []): JsonSchema => ({
		type: "object",
		required,
		properties,
	});
	const next = object(
		{
			pair: object({ x: { type: "string" } }, ["x"]),
			extra: object({ y: { type: "string" } }, ["y"]),
			tuned: { ...object({ z: { type: "string" } }, ["z"]), default: {} },
			hosts: { type: "array", items: object({ name: { type: "string" } }, ["name"]) },
		},
		["pair"],
	);
	expect(rowsOf(object({ next }), ["k"], () => ({}))).toEqual([
		{ key: "k.next.pair.x", type: "string", required: true, within: "k.next" },
		{ key: "k.next.extra.y", type: "string", required: true, within: "k.next.extra" },
		{ key: "k.next.tuned.z", type: "string", required: false, within: "k.next" },
		{ key: "k.next.hosts", type: "list of map", required: false, within: "k.next" },
	]);
});

it("writes a union told apart by one key by its variants: a key's default and requiredness when that key takes theirs", () => {
	const schema: JsonSchema = {
		oneOf: [
			{
				type: "object",
				required: ["mode"],
				properties: { mode: { const: "off", description: "Whether it runs." } },
			},
			{
				type: "object",
				required: ["mode", "hosts"],
				properties: {
					mode: { enum: ["on", "loud"] },
					hosts: { type: "array", items: { type: "string" } },
					header: { type: "string", default: "a" },
				},
			},
			{
				type: "object",
				required: ["mode", "header"],
				properties: { mode: { const: "quiet" }, header: { type: "string" } },
			},
		],
	};
	const rows = rowsOf(schema, ["u"], () => ({}));
	const by = (values: string[]) => [{ key: "u.mode", values }];
	expect(rows).toEqual([
		{
			key: "u.mode",
			type: "off | on | loud | quiet",
			required: true,
			description: "Whether it runs.",
		},
		{ key: "u.hosts", type: "list of string", required: true, when: by(["on", "loud"]) },
		{ key: "u.header", type: "string", default: "a", required: false, when: by(["on", "loud"]) },
		{ key: "u.header", type: "string", required: true, when: by(["quiet"]) },
	]);
	const table = referenceOf([{ section: "u", owner: "@mod/u", rows }]);
	expect(table).toContain("| `u.hosts` | list of string |  | when `u.mode` is `on` or `loud` |");
	expect(table).toContain("| `u.header` | string | `a` when `u.mode` is `on` or `loud` |  |");
	expect(table).toContain("| `u.header` | string |  | when `u.mode` is `quiet` |");
});

it("holds a variant's object's keys to both variants, outermost first, beside an optional object's", () => {
	const inner: JsonSchema = {
		oneOf: [
			{ type: "object", required: ["mode"], properties: { mode: { const: "off" } } },
			{
				type: "object",
				required: ["mode", "hosts"],
				properties: { mode: { enum: ["a", "b", "c"] }, hosts: { type: "string" } },
			},
		],
	};
	const schema: JsonSchema = {
		oneOf: [
			{ type: "object", required: ["kind"], properties: { kind: { const: "plain" } } },
			{
				type: "object",
				required: ["kind", "check"],
				properties: { kind: { const: "checked" }, check: inner, extra: inner },
			},
		],
	};
	const rows = rowsOf(schema, ["s"], () => ({})).filter((r) => r.key.endsWith(".hosts"));
	expect(rows.map((r) => [r.key, r.required, r.within, r.when])).toEqual([
		[
			"s.check.hosts",
			true,
			undefined,
			[
				{ key: "s.kind", values: ["checked"] },
				{ key: "s.check.mode", values: ["a", "b", "c"] },
			],
		],
		[
			"s.extra.hosts",
			true,
			"s.extra",
			[
				{ key: "s.kind", values: ["checked"] },
				{ key: "s.extra.mode", values: ["a", "b", "c"] },
			],
		],
	]);
	const table = referenceOf([{ section: "s", owner: "@mod/s", rows }]);
	expect(table).toContain(
		"| `s.extra.hosts` | string |  | when `s.kind` is `checked` and `s.extra` is set and `s.extra.mode` is `a`, `b` or `c` |",
	);
});

it("merges the keys of a union no one key tells apart, required only where every variant requires them", () => {
	const schema: JsonSchema = {
		oneOf: [
			{ type: "object", required: ["a"], properties: { a: { type: "string" } } },
			{
				type: "object",
				required: ["a", "b"],
				properties: { a: { type: "string" }, b: { type: "string" } },
			},
		],
	};
	expect(rowsOf(schema, ["u"], () => ({}))).toEqual([
		{ key: "u.a", type: "string", required: true },
		{ key: "u.b", type: "string", required: false },
	]);
});

it("tells a key read from env that no fixed key of the schema holds, as one under a map the operator names", () => {
	const schema = {
		type: "object",
		properties: {
			url: { type: "string" },
			idps: {
				type: "object",
				additionalProperties: { type: "object", properties: { type: { type: "string" } } },
			},
		},
	};
	const rows = rowsOf(schema, ["f"], () => ({}));
	expect(unfixedKeys(rows, ["f.url", "f.idps.google.type"])).toEqual(["f.idps.google.type"]);
});

it("reads from env only fixed keys of each section, never one under a map whose names are the operator's, naming the fragment", async () => {
	const unfixed = (await sectionsIn(packages)).flatMap((s) =>
		s.unfixed.map(
			(key) =>
				`${s.owner}'s config.example: ${key} is under a map the operator names; give its entries in the local layer`,
		),
	);
	expect(unfixed).toEqual([]);
});

it("finds keys in every section, so none is left out by a shape the reference cannot read", async () => {
	const empty = (await sectionsIn(packages))
		.filter((s) => s.rows.length === 0)
		.map((s) => s.section);
	expect(empty).toEqual([]);
});

it("writes a client metadata section under `sections`, by the module that adds it, after the sections", () => {
	const schema = { type: "object", properties: { hosts: { type: "array", default: [] } } };
	const rows = rowsOf(schema, ["sections", "c"], () => ({}));
	const reference = referenceOf([], [{ section: "c", owner: "@mod/c", rows }]);
	expect(reference).toContain("## Client metadata sections");
	expect(reference).toContain("### sections.c\n\nFrom `@mod/c`.");
	expect(reference).toContain("| `sections.c.hosts` | list of any | `[]` |  |  |");
});

it("finds the client metadata sections that full with every opt-in composes, each by its contributor", async () => {
	const found = await clientSectionsOf(root, packages);
	expect(found.find((s) => s.section === "client-secret")?.owner).toBe("@mod/clients");
	expect(found.filter((s) => s.rows.length === 0).map((s) => s.section)).toEqual([]);
});

it("finds each IdP type's settings that full with every opt-in composes, by the module that adds the type", async () => {
	const types = await idpTypesOf(root, packages);
	expect(types.map((t) => [t.section, t.owner])).toEqual([
		["apple", "@mod/idp-apple"],
		["entra", "@mod/idp-entra"],
		["github", "@mod/idp-github"],
		["google", "@mod/idp-google"],
		["oidc", "@mod/idp-oidc"],
	]);
	expect(types.find((t) => t.section === "oidc")?.rows.map((r) => r.key)).toContain(
		"federation.idps.<name>.algorithms",
	);
});

it("holds, committed, the reference generated from the workspace as it is now", async () => {
	const reference = referenceOf(
		await sectionsIn(packages),
		await clientSectionsOf(root, packages),
		await idpTypesOf(root, packages),
	);
	expect(readFileSync(referenceFile(root), "utf8")).toBe(reference);
});

it("describes every key of every section", async () => {
	const lacking = (await sectionsIn(packages)).flatMap(({ rows }) =>
		rows.filter((r) => !r.description).map((r) => r.key),
	);
	expect(lacking).toEqual([]);
});

it("describes every key of every client metadata section", async () => {
	const lacking = (await clientSectionsOf(root, packages)).flatMap(({ rows }) =>
		rows.filter((r) => !r.description).map((r) => r.key),
	);
	expect(lacking).toEqual([]);
});

it("describes every key of every IdP type's settings", async () => {
	const lacking = (await idpTypesOf(root, packages)).flatMap(({ rows }) =>
		rows.filter((r) => !r.description).map((r) => r.key),
	);
	expect(lacking).toEqual([]);
});

it("lists the keys inside a list of objects under its `<i>`, lists within it too, never required", () => {
	const issuer: JsonSchema = {
		type: "object",
		required: ["iss"],
		properties: {
			iss: { type: "string" },
			"accept-any-subject": { type: "boolean", default: false },
			keys: {
				type: "array",
				items: { type: "object", required: ["kid"], properties: { kid: { type: "string" } } },
			},
		},
	};
	const schema: JsonSchema = {
		type: "object",
		properties: {
			issuers: { type: "array", items: issuer },
			plain: { type: "array", items: { type: "string" } },
		},
	};
	expect(itemRowsOf(schema, ["j"]).map((r) => [r.key, r.required, r.default])).toEqual([
		["j.issuers.<i>.iss", false, undefined],
		["j.issuers.<i>.accept-any-subject", false, false],
		["j.issuers.<i>.keys", false, undefined],
		["j.issuers.<i>.keys.<i>.kid", false, undefined],
	]);
	expect(rowsOf(schema, ["j"], () => ({})).map((r) => r.key)).toEqual(["j.issuers", "j.plain"]);
});
