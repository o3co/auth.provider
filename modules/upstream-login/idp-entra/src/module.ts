import { externalJwt } from "@mod/external-jwt";
import { defineModule } from "@mod/kernel";
import { outbound } from "@mod/outbound";
import { outboundRefusals } from "@mod/outbound-policy";
import { idpType, idpTypes } from "@mod/upstreams";
import { settingsOf } from "./settings.ts";
import { opened } from "./upstream.ts";

export default defineModule(
	// Safe on many instances: each signs its own assertions, which share nothing.
	{ name: "idp-entra", replicaSafe: true, takes: [externalJwt, outbound, outboundRefusals] },
	(m) => [
		m.contribute(idpTypes).by(async (c) => {
			const out = await c.get(outbound);
			const jwt = await c.get(externalJwt);
			const { clock, random, log } = c;
			return idpType({
				type: "entra",
				settings: settingsOf(await c.get(outboundRefusals)),
				open: async (read, { idp }) => opened(read, out, jwt, { clock, random, log, idp }),
			});
		}),
	],
);
