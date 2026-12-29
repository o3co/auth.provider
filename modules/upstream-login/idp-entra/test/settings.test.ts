import type { Narrower } from "@mod/outbound";
import type { OutboundRefusals } from "@mod/outbound-policy";
import { expect, it } from "vitest";
import { settingsOf } from "../src/settings.ts";

const tenant = "72f988bf-86f1-41af-91ab-2d7cd011db47";
const another = "11111111-2222-4333-8444-555555555555";
const required = {
	tenants: [tenant],
	"client-id": "aaaaaaaa-0000-4000-8000-00000000000a",
	certificate: "cert",
	"private-key": "key",
};

const taking: OutboundRefusals = { explained: () => undefined };
const settings = settingsOf(taking);
const read = (more: Record<string, unknown> = {}) => settings.safeParse({ ...required, ...more });
const refusedAt = (more: Record<string, unknown>) =>
	read(more).error?.issues.map((issue) => issue.path.join("."));

it("gives each default Entra's own terms ask for", () => {
	expect(settings.parse(required)).toEqual({
		...required,
		"client-assertion-alg": "PS256",
		"client-assertion-lifetime": 300,
		authority: "https://login.microsoftonline.com",
		algorithms: ["RS256"],
		"clock-skew": 30,
	});
});

it("reads the tenant's and the application's ID in any case, in lowercase", () => {
	const id = required["client-id"];
	expect(read({ "client-id": id.toUpperCase() }).data?.["client-id"]).toBe(id);
	expect(read({ tenants: [tenant.toUpperCase()] }).data?.tenants).toEqual([tenant]);
});

it("refuses at boot tenants that name no tenant, more than one, or the one of personal accounts", () => {
	for (const tenants of [undefined, [], tenant, [tenant, another], [tenant, tenant]]) {
		expect([...new Set(refusedAt({ tenants }))], JSON.stringify(tenants)).toEqual(["tenants"]);
	}
	for (const one of [
		"",
		"common",
		"organizations",
		"contoso.onmicrosoft.com",
		`{${tenant}}`,
		`${tenant} `,
		"REPLACE-TENANT-ID",
		"9188040d-6c67-4c5b-b112-36a304b66dad",
		"9188040D-6C67-4C5B-B112-36A304B66DAD",
	]) {
		expect(refusedAt({ tenants: [one] }), one).toEqual(["tenants.0"]);
	}
	const issues = JSON.stringify(read({ tenants: [tenant, another] }).error?.issues);
	expect(issues).toContain("an IdP name of its own");
	expect(issues).not.toContain(another);
});

it("refuses at boot a client without its ID, certificate or key, and a client secret, which it does not take", () => {
	for (const name of ["client-id", "certificate", "private-key"]) {
		for (const value of [undefined, "", " ", "a\uD800"]) {
			expect(refusedAt({ [name]: value }), `${name} ${value}`).toEqual([name]);
		}
	}
	for (const id of ["client", `${required["client-id"]} `, "REPLACE-CLIENT-ID"]) {
		expect(refusedAt({ "client-id": id }), id).toEqual(["client-id"]);
	}
	expect(read({ "client-secret": "s" }).error?.issues).toEqual([
		expect.objectContaining({ code: "unrecognized_keys", keys: ["client-secret"] }),
	]);
});

it("signs assertions by PS256 alone, good for 5 to 10 minutes", () => {
	for (const alg of ["RS256", "none", "ES256", ""]) {
		expect(refusedAt({ "client-assertion-alg": alg }), alg).toEqual(["client-assertion-alg"]);
	}
	const lifetimeOf = (value: unknown) =>
		read({ "client-assertion-lifetime": value }).data?.["client-assertion-lifetime"];
	expect(["5m", "10m", "301s"].map(lifetimeOf)).toEqual([300, 600, 301]);
	expect(["299s", "601s", "0s", 300].map(lifetimeOf)).toEqual(Array(4).fill(undefined));
});

it("takes an authority that is an origin over https, or plain http at a loopback name", () => {
	for (const authority of ["https://login.microsoftonline.us", "http://127.0.0.1:9300"]) {
		expect(read({ authority }).success, authority).toBe(true);
	}
	for (const authority of [
		"",
		"not a url",
		"https://login.microsoftonline.com/",
		"https://login.microsoftonline.com/common",
		"https://login.microsoftonline.com?x=1",
		"http://login.microsoftonline.com",
	]) {
		expect(() => read({ authority }), authority).not.toThrow();
		expect(refusedAt({ authority }), authority).toEqual(["authority"]);
	}
});

it("refuses at boot, at the authority, a host outbound's policy refuses, Microsoft's own included", () => {
	const asked: { url: string; narrower: Narrower | undefined }[] = [];
	const refusing: OutboundRefusals = {
		explained: (url, narrower) => {
			asked.push({ url, narrower });
			return "not-allowed: name the host in outbound.allow";
		},
	};
	const refused = settingsOf(refusing).safeParse(required).error?.issues;
	expect(refused?.map((issue) => [issue.path, issue.message])).toEqual([
		[
			["authority"],
			"outbound's destination policy refuses it: not-allowed: name the host in outbound.allow",
		],
	]);
	expect(asked).toEqual([
		{
			url: "https://login.microsoftonline.com",
			narrower: { hosts: ["login.microsoftonline.com"] },
		},
	]);
});

it("takes a clock skew of whole seconds from 0s to 5m, and only asymmetric algorithms", () => {
	const skewOf = (skew: unknown) => read({ "clock-skew": skew }).success;
	expect(["0s", "300s", "5m"].map(skewOf)).toEqual([true, true, true]);
	expect(["301s", "-1s", "1.5s", 30].map(skewOf)).toEqual(Array(4).fill(false));
	for (const algorithms of [["HS256"], ["none"], []]) {
		expect(read({ algorithms }).success, String(algorithms)).toBe(false);
	}
});

it("refuses at boot two RSA algorithms at once, as Entra's keys, naming none, could be read under neither", () => {
	for (const algorithms of [["RS256"], ["PS256"], ["RS256", "ES256"], ["ES256", "EdDSA"]]) {
		expect(read({ algorithms }).success, String(algorithms)).toBe(true);
	}
	for (const algorithms of [
		["RS256", "PS256"],
		["RS256", "ES256", "RS384"],
	]) {
		expect(refusedAt({ algorithms }), String(algorithms)).toEqual(["algorithms"]);
	}
});
