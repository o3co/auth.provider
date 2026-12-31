/** What tells each ML-DSA set's keys: the platform's name of them, and the length of `pub` (FIPS 204, table 2). A Map, so no inherited name is a set. */
export const mlDsa: ReadonlyMap<
	unknown,
	{ readonly keyType: string; readonly publicBytes: number }
> = new Map([
	["ML-DSA-44", { keyType: "ml-dsa-44", publicBytes: 1312 }],
	["ML-DSA-65", { keyType: "ml-dsa-65", publicBytes: 1952 }],
	["ML-DSA-87", { keyType: "ml-dsa-87", publicBytes: 2592 }],
]);
