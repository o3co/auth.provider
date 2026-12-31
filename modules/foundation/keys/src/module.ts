import { routes } from "@mod/http";
import { contract, defineModule } from "@mod/kernel";
import { accessTokenSigning, keys } from "./contract.ts";
import { jwksResponse } from "./jwks/jwks.ts";
import { section } from "./section.ts";
import { deprecatedForSigning, type Rings, readRings } from "./signing/ring.ts";
import { accessSigner, signer } from "./signing/signer.ts";

const rings = contract<Rings>("keys.rings");
const keySetPath = "/.well-known/jwks.json";

// Safe on many instances given the same keys on each (deployment-guarantees, Several instances).
export default defineModule({ name: "keys", replicaSafe: true, section, takes: [] }, (m) => [
	m.provide(rings).by((c) => {
		const read = readRings(c.section);
		if ("unreadable" in read) {
			return c.refuse(
				`keys.${read.unreadable}`,
				`not readable as a key of the kind keys.${read.alg} names: write a PEM key of that kind (the example's REPLACE- placeholder is none)`,
			);
		}
		// The default ring's alone: a further one of such an algorithm is kept on purpose.
		const { alg } = read.defaultRing.signing;
		if (deprecatedForSigning(alg)) {
			c.onStart(() => c.log.warn("keys.signing_algorithm_deprecated", { alg }));
		}
		return read;
	}),
	m.provide(keys).by(async (c) => ({
		...signer(await c.get(rings), c.clock.now, c.log),
		keySetPath: () => keySetPath,
	})),
	m
		.provide(accessTokenSigning)
		.by(async (c) => accessSigner(await c.get(rings), c.clock.now, c.log)),
	m.contribute(routes).by(async (c) => {
		const current = await c.get(rings);
		return {
			method: "GET",
			changesState: false,
			path: keySetPath,
			// Public keys a page may read from any listed origin.
			cors: {},
			handle: (request) => jwksResponse(current, c.clock.now(), request, c.section["jwks-cache"]),
		};
	}),
]);
