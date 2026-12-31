import { grantAmr } from "@mod/acr";
import { grants } from "@mod/grants";
import { routes } from "@mod/http";
import { defineModule } from "@mod/kernel";
import { answeringTakes, grantAmrIn } from "./answering/answering.ts";
import { grantTakes, passkeyGrantIn } from "./grant/grant.ts";
import { optionsRouteIn, optionsTakes } from "./options/options.ts";
import { type Settings, section } from "./section.ts";

/** What the module takes: its helpers' (`passkeyGrantIn`, `optionsRouteIn`). */
const takes = (s: Settings) => [...grantTakes, ...optionsTakes, ...answeringTakes(s)];

export default defineModule({ name: "webauthn-login", section, replicaSafe: true, takes }, (m) => [
	m.contribute(grants).by(passkeyGrantIn),
	m.contribute(grantAmr).by(grantAmrIn),
	m.contribute(routes).by(optionsRouteIn),
]);
