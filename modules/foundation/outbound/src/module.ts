import { isLoopbackAddress } from "@mod/address-reach";
import { hostList } from "@mod/host-entries";
import { type BuildContext, contract, defineModule } from "@mod/kernel";
import {
	type CredentialPolicy,
	credentialPolicy,
	type Narrower,
	type OutboundLimits,
	type OutboundRefusals,
	outboundLimits,
	outboundRefusals,
	policyOf,
	policySettings,
} from "@mod/outbound-policy";
import { isFloor, tlsOptions } from "@mod/tls-options";
import { urlSetting } from "@mod/url-setting";
import { z } from "zod";
import {
	type Outbound,
	type OutboundRequest,
	OutboundUnavailable,
	outbound,
	type SignedOutbound,
	signedOutbound,
} from "./contract.ts";
import { sentRequest } from "./credential/credential.ts";
import { crlFetchOf } from "./crl-fetch/crl-fetch.ts";
import {
	inProcessPool,
	LookupRefused,
	type Lookups,
	lookupShares,
	lookupsOver,
	type Pool,
} from "./lookups/contract.ts";
import { plainIpv4Rules, plainIpv4Setting, takesIpv4 } from "./plain-ipv4.ts";
import { type ResolverPool, resolverPool } from "./resolver-process/contract.ts";
import { noticesOver } from "./revocation/notices.ts";
import { type Fetched, revocationOver, storeTrust, type Verdict } from "./revocation/revocation.ts";
import { revocationSection, startWarnings } from "./revocation/settings.ts";
import type { Tls } from "./tls/tls.ts";
import { type TlsProcesses, tlsProcesses } from "./tls-process/contract.ts";
import {
	type Lookup,
	type PeerCheck,
	type Resolver,
	type Route,
	send,
	systemLookup,
} from "./transport/transport.ts";

export const section = policySettings
	.safeExtend({
		"max-concurrent": z
			.number()
			.int()
			.min(1)
			.max(1024)
			.prefault(16)
			.describe("Requests under way at once; one more is unavailable at once."),
		"direct-despite-proxy": z
			.boolean()
			.prefault(false)
			.describe(
				"Whether to boot while a proxy variable is set and no proxy is configured; the variables are never read.",
			),
		proxy: urlSetting({ schemes: ["http"], origin: true })
			.optional()
			.describe(
				"The proxy every https request goes through by CONNECT, but to direct hosts; it resolves names and checks their addresses.",
			),
		"proxy-authorization": z
			.string()
			.regex(
				/^[\x21-\x7e](?:[\x20-\x7e]*[\x21-\x7e])?$/,
				"printable ASCII on one line, no space at either end",
			)
			.refine((value) => !value.startsWith("REPLACE-"), "a sample left in place")
			.optional()
			.describe(
				"The Proxy-Authorization value the proxy asks for, such as `Basic …`: printable ASCII on one line.",
			),
		"direct-hosts": hostList.describe(
			"The hosts reached directly while a proxy is set; `.name` covers the name and the names under it.",
		),
		"plain-ipv4": plainIpv4Setting,
		resolution: z
			.enum(["helper", "in-process"])
			.prefault("helper")
			.describe(
				"Where names are resolved, as the system resolves them: `helper`, in helper processes, one ended once no request waits on its lookups; `in-process`, here, where no deadline stops a lookup.",
			),
		"max-lookups": z
			.number()
			.int()
			.min(1)
			.max(1024)
			.optional()
			.describe(
				"Names resolving at once, the outside party's half among them; one more is unavailable at once. Four by default, never more than max-concurrent.",
			),
		revocation: revocationSection,
	})
	.refine((s) => s["max-lookups"] === undefined || s["max-lookups"] <= s["max-concurrent"], {
		message: "max-lookups is never more than max-concurrent",
		path: ["max-lookups"],
	})
	.refine((s) => s["proxy-authorization"] === undefined || s.proxy !== undefined, {
		message: "proxy-authorization is for a proxy: set proxy too",
		path: ["proxy-authorization"],
	})
	.superRefine((s, context) => {
		for (const [holds, message] of plainIpv4Rules) {
			if (!holds(s)) context.addIssue({ code: "custom", message, path: ["plain-ipv4"] });
		}
	});

const proxyVariables = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"].flatMap((name) => [
	name,
	name.toLowerCase(),
]);

/** Runs at most `max` at once; one more is unavailable at once, and a place is given back however a run ends. */
function places(max: number) {
	let taken = 0;
	return async <T>(run: () => Promise<T>): Promise<T> => {
		if (taken >= max) throw new OutboundUnavailable("busy");
		taken++;
		try {
			return await run();
		} finally {
			taken--;
		}
	};
}

/** Names resolving at once: the setting, else four, never more than `max-concurrent`. */
const maxLookupsOf = (settings: z.output<typeof section>) =>
	settings["max-lookups"] ?? Math.min(4, settings["max-concurrent"]);

/** The two pools a section's lookups run in, the deployment's own and the outside party's, and their shares. */
export interface LookupPools {
	readonly own: Pool;
	readonly outside: Pool;
	readonly shares: { readonly own: number; readonly outside: number };
}

/** A pool of no place: an outside party's where its share is none. */
const noPool: Pool = { run: () => undefined };

/** A pool's lookups as a request's resolver: their refusals as outbound's own. */
const resolverOf =
	(lookups: Lookups, family?: 4): Resolver =>
	(name, signal) =>
		lookups.resolve(name, family, signal).catch((error: unknown) => {
			if (!(error instanceof LookupRefused)) throw error;
			throw new OutboundUnavailable(error.failure === "unavailable" ? "busy" : error.failure);
		});

interface Paths {
	readonly fetch: Outbound["fetch"];
	readonly fetchSigned: SignedOutbound["fetch"];
	readonly explained: OutboundRefusals["explained"];
	readonly plainInternal: NonNullable<OutboundRefusals["plainInternal"]>;
	readonly browsedRefusal: NonNullable<OutboundRefusals["browsedRefusal"]>;
	readonly credentialRefusalOf: CredentialPolicy["refusalOf"];
	readonly limitsOf: OutboundLimits["of"];
	readonly lookupsOf: NonNullable<OutboundLimits["lookupsOf"]>;
	readonly connectionsOf: NonNullable<OutboundLimits["connectionsOf"]>;
}

/** TLS connections at once to destinations an outside party chose, each a process of its own. */
const tlsProcessesAtOnce = 1;

/** A floor not tls-options' own handed to `outboundOver`: the composition is wrong, not a setting. */
export class NotTheFloor extends TypeError {
	constructor() {
		super("the TLS floor is not one tls-options made: provide it from @mod/tls-options");
	}
}

/** What the paths log by, their clock, and the signal that ends what runs in the background. */
export interface Runtime {
	readonly log?: {
		warn(event: string, fields: Readonly<Record<string, string | number>>): void;
		debug(event: string, fields: Readonly<Record<string, string | number>>): void;
	};
	readonly now?: () => number;
	/** The kernel's monotonic time, which holds a checked TLS connection to its deadline. */
	readonly monotonic?: () => number;
	readonly stopping?: AbortSignal;
}

/** The outbound paths over a resolver; the module passes the system's, a test its own. */
/** `deadlineOf` makes a request's one deadline; a test gives one it fires itself. */
export function outboundOver(
	settings: z.output<typeof section>,
	/** The pools to resolve in; a lookup function, as a test gives, runs in this process. */
	lookupsIn: LookupPools | Lookup,
	/** The floor every TLS connection holds to, and a test's authorities. */
	tls: Tls,
	deadlineOf: (ms: number) => AbortSignal = AbortSignal.timeout,
	/** In this process, the lookups at once; else as the settings and the threadpool give. */
	lookupsAtOnce?: number,
	runtime: Runtime = {},
	/** Where TLS to a destination an outside party chose is made. */
	helpers: TlsProcesses = tlsProcesses({ size: tlsProcessesAtOnce }),
): Paths {
	// A copy of the floor, or another's value, may carry a weaker one: tls-options' own alone is taken.
	// Each read once, so what was checked is what is sent: the caller's object is never read again.
	const { floor, ca } = tls;
	if (!isFloor(floor)) throw new NotTheFloor();
	const checked: Tls = Object.freeze({ floor, ...(ca === undefined ? {} : { ca }) });
	const pools =
		typeof lookupsIn === "function"
			? inProcessPools(settings, lookupsIn, lookupsAtOnce)
			: lookupsIn;
	const own = lookupsOver(pools.own);
	const outside = lookupsOver(pools.outside);
	const policy = policyOf(settings);
	const direct = settings["direct-hosts"];
	const route: Route | undefined =
		settings.proxy === undefined
			? undefined
			: {
					proxy: new URL(settings.proxy),
					// The proxy is the deployment's own: its name resolves in the deployment's pool.
					resolve: resolverOf(own),
					...(settings["proxy-authorization"]
						? { authorization: settings["proxy-authorization"] }
						: {}),
					direct: (host) => policy.listed(host, direct),
				};
	const requestPlace = places(settings["max-concurrent"]);
	const check = peerCheckOf(settings, checked, {
		...runtime,
		fetch: crlFetchOf(
			settings.revocation.hosts,
			policy,
			route,
			resolverOf(outside),
			checked,
			deadlineOf,
		),
		// A refresh takes a place of its own where one is free, else waits for the next check.
		inBackground: (refresh) => {
			const stopping = runtime.stopping ?? new AbortController().signal;
			requestPlace(() => refresh(stopping)).catch(() => {});
		},
	});
	const go = async (url: string, request: OutboundRequest, narrower: Narrower, signed: boolean) => {
		const limits = policy.limitsOf(narrower, signed);
		const sent = sentRequest(request, signed);
		const admitted = policy.admit(url, narrower, signed);
		// Names an outside party chose resolve in a pool of their own, so theirs never hold every lookup.
		// A plain-ipv4 pair's name is resolved for IPv4 alone; the policy checks every answer as ever.
		const resolving = resolverOf(
			narrower.outsideChosen ? outside : own,
			takesIpv4(settings["plain-ipv4"], admitted) ? 4 : undefined,
		);
		return requestPlace(() =>
			send(admitted, sent, limits, resolving, policy, route, checked, deadlineOf, {
				...(check ? { check } : {}),
				...(runtime.monotonic ? { monotonic: runtime.monotonic } : {}),
				...(narrower.outsideChosen ? { helpers } : {}),
			}),
		);
	};
	return {
		fetch: (url, request = {}, narrower = {}) => go(url, request, narrower, false),
		fetchSigned: (url, request, narrower) => go(url, request, narrower, true),
		credentialRefusalOf: policy.credentialRefusal,
		explained: policy.explain,
		plainInternal: policy.plainInternal,
		browsedRefusal: policy.browsedRefusal,
		// The call `go` cuts a request by, for a plain request.
		limitsOf: (narrower) => policy.limitsOf(narrower, false),
		lookupsOf: (narrower) => (narrower?.outsideChosen ? pools.shares.outside : pools.shares.own),
		connectionsOf: async (narrower) => {
			if (!narrower?.outsideChosen) return settings["max-concurrent"];
			return (await helpers.starts()) ? tlsProcessesAtOnce : 0;
		},
	};
}

/**
 * The check of a peer's revocation each TLS request waits on, none where no CRL host is listed. It
 * warns of what is not good and lets the request go, whatever it finds (0.20).
 */
function peerCheckOf(
	settings: z.output<typeof section>,
	tls: Tls,
	runtime: Runtime & {
		fetch(url: string, signal: AbortSignal): Promise<Fetched>;
		inBackground(refresh: (signal: AbortSignal) => Promise<unknown>): void;
	},
): PeerCheck | undefined {
	const r = settings.revocation;
	if (r.hosts.length === 0) return undefined;
	const now = runtime.now ?? Date.now;
	const revocation = revocationOver({
		trust: storeTrust(tls.ca),
		hosts: r.hosts,
		crlEntries: r["crl-entries"],
		fetching: {
			fetch: runtime.fetch,
			inBackground: runtime.inBackground,
			now,
			failureMs: r["failure-lifetime"],
			crlTtlMs: r["crl-ttl"],
		},
	});
	const quiet = { warn: () => {}, debug: () => {} };
	const notice = noticesOver(runtime.log ?? quiet, now, r["accept-unconfirmed"]);
	return async (chainOf, signal) => {
		let verdict: Verdict;
		try {
			const chain = chainOf();
			verdict = chain
				? await revocation.check(chain.leaf, chain.sent, signal)
				: { kind: "unconfirmed", reason: "path" };
		} catch {
			// Material that cannot be read is unconfirmed, never the request's failure.
			verdict = { kind: "unconfirmed", reason: "malformed" };
		}
		notice(verdict);
	};
}

/**
 * Lookups in this process with `lookup`: the shares of `lookupsAtOnce` where given, else of
 * `max-lookups` held to half the threadpool.
 */
function inProcessPools(
	settings: z.output<typeof section>,
	lookup: Lookup,
	lookupsAtOnce?: number,
): LookupPools {
	const shares =
		lookupsAtOnce === undefined
			? lookupShares({
					maxLookups: maxLookupsOf(settings),
					inProcess: { threadpool: process.env.UV_THREADPOOL_SIZE },
				})
			: lookupShares({ maxLookups: lookupsAtOnce });
	return {
		own: inProcessPool(shares.own, lookup),
		outside: shares.outside > 0 ? inProcessPool(shares.outside, lookup) : noPool,
		shares,
	};
}

/** Each pool's resolver helper, started for its share; a refused start ends both before boot is refused. */
async function startedPools(
	c: BuildContext<unknown>,
	shares: LookupPools["shares"],
): Promise<LookupPools> {
	const poolOf = (pool: string, size: number) =>
		resolverPool({ pool, size, warn: c.log.warn, now: () => c.clock.now() });
	const started: ResolverPool[] = [poolOf("own", shares.own)];
	if (shares.outside > 0) started.push(poolOf("outside", shares.outside));
	const stopAll = () => Promise.all(started.map((pool) => pool.stop())).then(() => {});
	c.onStop(stopAll);
	try {
		await Promise.all(started.map((pool) => pool.start()));
	} catch {
		await stopAll();
		c.refuse(
			"outbound.resolution",
			"the resolver's helper process did not start: allow it to start, or set resolution = in-process",
		);
	}
	const [ownPool, outsidePool] = started as [ResolverPool, ResolverPool?];
	return { own: ownPool, outside: outsidePool ?? noPool, shares };
}

const paths = contract<Paths>("outbound.paths");

export default defineModule(
	{ name: "outbound", section, replicaSafe: true, takes: [tlsOptions] },
	(m) => [
		m.provide(paths).by(async (c) => {
			const tls = { floor: await c.get(tlsOptions) };
			const helpers = tlsProcesses({ size: tlsProcessesAtOnce });
			c.onStop(() => helpers.stop());
			// What runs in the background, a CRL's refresh, ends as the app stops.
			const stopping = new AbortController();
			c.onStop(async () => stopping.abort());
			const monotonic = c.clock.monotonic;
			const runtime: Runtime = {
				log: {
					warn: (event, fields) => c.log.warn(event, fields),
					debug: (event, fields) => c.log.debug(event, fields),
				},
				now: () => c.clock.now(),
				...(monotonic ? { monotonic: () => monotonic.call(c.clock) } : {}),
				stopping: stopping.signal,
			};
			/** The paths over these lookups, a floor not tls-options' own refusing boot as composed wrong. */
			const over = (lookups: LookupPools | Lookup) => {
				try {
					return outboundOver(c.section, lookups, tls, undefined, undefined, runtime, helpers);
				} catch (error) {
					if (error instanceof NotTheFloor) return c.refuse("outbound", error.message);
					throw error;
				}
			};
			const { proxy } = c.section;
			// Their count alone: what goes to them, passwords, tokens, credentials and keys, is in the clear.
			const plainInternal = c.section["plain-internal"].length;
			if (plainInternal > 0) c.log.warn("outbound.plain_internal", { count: plainInternal });
			// The operator's other loosenings, each said at every start by its count or reason alone.
			const counted = [
				["outbound.plain_loopback", c.section["plain-loopback"].length],
				["outbound.plain_ipv4", c.section["plain-ipv4"].length],
				["outbound.internal_hosts", c.section["internal-hosts"].length],
			] as const;
			for (const [event, count] of counted) if (count > 0) c.log.warn(event, { count });
			if (c.section["allow-any-public"]) {
				c.log.warn("outbound.any_public_host", {
					reason: "any public host is reached by name, not only those outbound.allow lists",
				});
			}
			if (c.section.resolution === "in-process") {
				c.log.warn("outbound.resolution_in_process", {
					reason: "names resolve in the app's own process, not in helpers",
				});
			}
			// Neither names the proxy: a log line carries no value.
			if (proxy !== undefined) {
				c.log.warn("outbound.proxy_checks_addresses", {
					reason: "the proxy, not outbound, resolves names and checks where they lead",
				});
				if (c.section["proxy-authorization"] && !isLoopbackAddress(new URL(proxy).hostname)) {
					c.log.warn("outbound.proxy_credentials_in_clear", {
						reason: "the proxy's credentials go in the clear",
					});
				}
			}
			for (const [event, fields] of startWarnings(c.section.revocation)) c.log.warn(event, fields);
			const present = proxyVariables.filter((name) => (process.env[name] ?? "") !== "");
			if (proxy === undefined && present.length > 0 && !c.section["direct-despite-proxy"]) {
				c.refuse(
					"outbound",
					`${present.join(", ")} is set and never read: write outbound.proxy, or declare direct-despite-proxy`,
				);
			}
			if (c.section.resolution === "in-process") return over(systemLookup);
			return over(await startedPools(c, lookupShares({ maxLookups: maxLookupsOf(c.section) })));
		}),
		// One set of counts for both paths.
		m.provide(outbound).by(async (c) => ({ fetch: (await c.get(paths)).fetch })),
		m.provide(signedOutbound).by(async (c) => ({ fetch: (await c.get(paths)).fetchSigned })),
		m.provide(outboundRefusals).by(async (c) => {
			const { explained, plainInternal, browsedRefusal } = await c.get(paths);
			return { explained, plainInternal, browsedRefusal };
		}),
		m.provide(credentialPolicy).by(async (c) => ({
			refusalOf: (await c.get(paths)).credentialRefusalOf,
		})),
		m.provide(outboundLimits).by(async (c) => {
			const { limitsOf, lookupsOf, connectionsOf } = await c.get(paths);
			return { of: limitsOf, lookupsOf, connectionsOf };
		}),
	],
);
