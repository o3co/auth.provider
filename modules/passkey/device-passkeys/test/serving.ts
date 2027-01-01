import { createHash } from "node:crypto";
import { auditStandIn } from "@mod/audit/testing";
import { listening } from "@mod/http";
import http from "@mod/http/module";
import { httpConfig } from "@mod/http/testing";
import httpServer from "@mod/http-server/module";
import { type SignerProofs, signerProofs } from "@mod/jwt-bearer";
import { assemble, defineModule, kernelConfig, Unavailable } from "@mod/kernel";
import { quietRuntime } from "@mod/kernel/testing";
import { passkeyWitnessing, registrations } from "@mod/passkeys";
import passkeysModule from "@mod/passkeys/module";
import { passkeysConfig } from "@mod/passkeys/testing";
import { rateLimitStandIn } from "@mod/rate-limit/testing";
import { type SenderBindings, senderBinding } from "@mod/sender-binding";
import { simulatedStore } from "@mod/store/testing";
import { subjectRevocation } from "@mod/subject-revocation";
import { subjectRevocationStandIn } from "@mod/subject-revocation/testing";
import webauthn from "@mod/webauthn/module";
import {
	type CreationOptions,
	type RequestOptions,
	softwareAuthenticator,
	testOrigin,
	webauthnConfig,
} from "@mod/webauthn/testing";
import webauthnStore from "@mod/webauthn-store/module";
import { afterEach, expect } from "vitest";
import { secondFactorHolding } from "../src/contract.ts";
import devicePasskeys from "../src/module.ts";

export const phones = "https://phones.example";
export const page = { origin: testOrigin };
export const digest = (signer: string) =>
	createHash("sha256")
		.update(JSON.stringify([phones, signer]))
		.digest("base64url");

let stop = async () => {};
/** Stops the app served last, as the end of each test does. */
export const stopped = () => stop();
afterEach(stopped);

/** A proof as the scripted `signerProofs` reads it: who signs it, and what it says. */
export const signed = (claims: Record<string, unknown>, signer = "phone-1", subject = "alice") =>
	JSON.stringify({ signer, subject, claims });

type Verify = SignerProofs["verify"];
export type Answer = { status: number; headers: Headers; body: Record<string, unknown> };

export async function serve(
	section: Record<string, unknown> = {},
	{
		keepsFactors = true,
		passkeys: kept = {},
	}: { keepsFactors?: boolean; passkeys?: Parameters<typeof passkeysConfig>[0] } = {},
) {
	let now = 1_800_000_000_000;
	const store = simulatedStore();
	const recorded = auditStandIn();
	const asked: Parameters<Verify>[1][] = [];
	const state = {
		trusted: true,
		down: undefined as "devices" | "factors" | "holding" | undefined,
		/** The subjects that hold a second factor. */
		factors: new Set<string>(),
		/** Whether the passkey witness's mark cannot be set for a registration. */
		unmarked: false,
	};
	const standIns = defineModule({ name: "stand-ins", replicaSafe: false, takes: [] }, (m) => [
		m.provide(signerProofs).by(() => ({
			proving: () => ({ kind: "proving" }),
			verify: async (proof, ask) => {
				asked.push(ask);
				if (state.down === "devices") throw new Unavailable("jwt-bearer");
				if (!state.trusted) return { kind: "invalid", reason: "untrusted signer" };
				return { kind: "proved", entry: phones, hardware: true, ...JSON.parse(proof) };
			},
		})),
		m
			.provide(senderBinding)
			.by(() => ({ provesKeys: () => true }) as Partial<SenderBindings> as SenderBindings),
		m.contribute(passkeyWitnessing).by(() => ({
			settle: async (_subject, at, holds) => {
				const unset = state.unmarked && at === "registration";
				if (unset || state.down === "holding") throw new Unavailable("passkey-witness");
				return holds();
			},
			emptied: async () => {
				if (state.down === "holding") throw new Unavailable("passkey-witness");
			},
		})),
		...(keepsFactors
			? [
					m.contribute(secondFactorHolding).by(() => ({
						declaredBy: "stand-ins",
						held: async (subject) => {
							if (state.down === "factors") throw new Unavailable("mfa");
							return state.factors.has(subject);
						},
					})),
				]
			: []),
	]);
	const app = await assemble({
		modules: [
			http,
			httpServer,
			rateLimitStandIn,
			subjectRevocationStandIn,
			store.module,
			webauthnStore,
			webauthn,
			passkeysModule,
			recorded.module,
			standIns,
			devicePasskeys,
		],
		config: {
			...kernelConfig(),
			...httpConfig({ "public-origin": testOrigin, "trusted-proxies": ["127.0.0.1"] }),
			...webauthnConfig(),
			...passkeysConfig(kept),
			"device-passkeys": { issuers: [phones], ...section },
		},
		runtime: quietRuntime({ clock: { now: () => now } }),
	});
	await app.start();
	stop = () => app.stop(1000);
	const base = `http://127.0.0.1:${app.get(listening).port()}/oauth/device-passkeys`;
	const send = async (
		path: "registration/options" | "registration/verify" | "removal",
		body: unknown,
		source = "198.51.100.1",
	): Promise<Answer> => {
		const res = await fetch(`${base}/${path}`, {
			method: "POST",
			headers: {
				"content-type": "application/json",
				"x-forwarded-proto": "https",
				"x-forwarded-for": source,
			},
			body: JSON.stringify(body),
		});
		const text = await res.text();
		return { status: res.status, headers: res.headers, body: text === "" ? {} : JSON.parse(text) };
	};
	const listed = async (subject = "alice") =>
		(await app.get(registrations).listed(subject)).map(({ id }) => id);
	const asking = { purpose: "registration-options" };
	/** Creation options, asked by a device alone or with an assertion. */
	const options = (assertion?: unknown, challenge?: string, signer?: string, subject?: string) =>
		send("registration/options", {
			device_proof: signed({ ...asking, ...(challenge ? { challenge } : {}) }, signer, subject),
			...(assertion ? { assertion } : {}),
		});
	/** Creates a passkey by the options answered, and sends it with the device's proof. */
	const verify = (
		{ body }: Answer,
		authenticator = softwareAuthenticator(),
		{
			signer = "phone-1",
			subject = "alice",
			claims = {} as Record<string, unknown>,
			more = {},
		} = {},
	) => {
		const made = body.options as CreationOptions;
		const named = { purpose: "registration", challenge: made.challenge, ...claims };
		return send("registration/verify", {
			device_proof: signed(named, signer, subject),
			response: authenticator.create(made, page),
			...more,
		});
	};
	return {
		...{ app, store, state, asked, events: recorded.events, send, listed, options, verify },
		revoke: () => app.get(subjectRevocation).revoke("alice"),
		advance: (ms: number) => {
			now += ms;
		},
	};
}
export type Served = Awaited<ReturnType<typeof serve>>;

/** Registers a first passkey from a device, and answers the authenticator that holds it. */
export async function registered(s: Served, authenticator = softwareAuthenticator()) {
	expect((await s.verify(await s.options(), authenticator)).status).toBe(200);
	return authenticator;
}

/** What the subject's passkey asserts for the challenge a device is asked to come back with. */
export async function asserted(
	s: Served,
	by: ReturnType<typeof softwareAuthenticator>,
	signer?: string,
) {
	const { status, body } = await s.options(undefined, undefined, signer);
	expect([status, body.kind]).toEqual([200, "assertion"]);
	const given = body.options as RequestOptions;
	return { assertion: by.get(given, page), challenge: given.challenge };
}

/** Runs `landing` as `passkeys` writes the record, after its first ask, and answers whether it ran. */
export const during = (s: Served, landing: () => Promise<void> | void) => {
	let landed = false;
	const once = async () => {
		if (landed) return;
		landed = true;
		await landing();
	};
	s.store.beforeNext("putIfAbsent", "webauthn-store.credentials", once);
	s.store.beforeNext("batchAcross", "webauthn-store.credentials", once);
	return () => landed;
};

/** What was answered, whole: a refusal tells no more than its word. */
export const answered = ({ status, body }: Answer) => ({ status, body });
export const unproved = { status: 401, body: { error: "invalid_device_proof" } };
export const refusals = (s: Served) =>
	s.events
		.filter(({ kind }) => kind === "device_passkey.registration.refused")
		.map(({ subject, attributes }) => ({ subject, attributes }));
/** A refusal as recorded: of the subject once the proof told one. */
export const refusedFor = (reason: string, subject?: string) => ({
	subject,
	attributes: { reason, source: "198.51.100.1" },
});
