import { expect, it } from "vitest";
import { harness } from "../../../test/harness.ts";

it("keeps a grant never connected its connection time and as long again, whatever retention says", async () => {
	const h = await harness({ settings: { retention: "1d" } });
	const id = String((await h.lodge()).json?.grant_id);
	h.advance(1_200_000 - 1);
	expect(h.stores.peek(id)).toMatchObject({ status: "pending" });
	h.advance(1);
	expect(h.stores.peek(id)).toBeUndefined();
});

it("keeps a connected grant's record retention past its end", async () => {
	const h = await harness({ settings: { retention: "1d", "default-lifetime": "1h" } });
	const { id } = await h.connected();
	h.advance(3_600_000 + 86_400_000 - 1);
	expect(h.stores.peek(id)).toBeDefined();
	h.advance(1);
	expect(h.stores.peek(id)).toBeUndefined();
});

it("keeps a revoked grant's record retention past its revocation, and its subject no longer lists it", async () => {
	const h = await harness({ settings: { retention: "1d" } });
	const { id } = await h.connected();
	h.advance(86_400_000);
	expect((await h.grantCall(id, "revoke")).status).toBe(204);
	const listed = await h.stores.subjects.members("alice");
	expect(listed.map((m) => m.member)).not.toContain(id);
	h.advance(86_400_000 - 1);
	expect((await h.grantCall(id, "token")).status).toBe(410);
	h.advance(1);
	expect((await h.grantCall(id, "token")).status).toBe(404);
});

it("keeps a grant revoked past its end no longer than retention past that end", async () => {
	const h = await harness({ settings: { retention: "1d", "default-lifetime": "1h" } });
	const { id } = await h.connected();
	h.advance(7_200_000);
	await h.grantCall(id, "revoke");
	h.advance(86_400_000 - 3_600_000 - 1);
	expect(h.stores.peek(id)).toMatchObject({ status: "revoked" });
	h.advance(1);
	expect(h.stores.peek(id)).toBeUndefined();
});

it("keeps a grant its client revoked before it was ever connected its connection time past the revocation, whatever retention says", async () => {
	const h = await harness({ settings: { retention: "1d" } });
	const id = String((await h.lodge()).json?.grant_id);
	h.advance(60_000);
	expect((await h.grantCall(id, "revoke")).status).toBe(204);
	// connect-lifetime is 10m here: gone 10m from its revocation.
	h.advance(600_000 - 1);
	expect(h.stores.peek(id)).toMatchObject({ status: "revoked" });
	h.advance(1);
	expect(h.stores.peek(id)).toBeUndefined();
});

it("keeps a grant revoked past its intent's end, never connected, its connection time past that end", async () => {
	const h = await harness({ settings: { retention: "1d" } });
	const id = String((await h.lodge()).json?.grant_id);
	h.advance(900_000);
	expect((await h.grantCall(id, "revoke")).status).toBe(204);
	h.advance(1_200_000 - 900_000 - 1);
	expect(h.stores.peek(id)).toMatchObject({ status: "revoked" });
	h.advance(1);
	expect(h.stores.peek(id)).toBeUndefined();
});

it("keeps a pending grant its subject's revocation ended its connection time past that revocation", async () => {
	const h = await harness({ settings: { retention: "1d" } });
	const id = String((await h.lodge()).json?.grant_id);
	await h.revoke("alice");
	h.advance(600_000 - 1);
	expect(h.stores.peek(id)).toMatchObject({ status: "revoked" });
	h.advance(1);
	expect(h.stores.peek(id)).toBeUndefined();
});
