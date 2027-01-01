import { tmpdir } from "node:os";
import { expect, it } from "vitest";
import { baseEnv, freePort, launch } from "../src/driver.ts";

/** A target that answers http at `port` and goes on running whatever SIGTERM asks. */
const deaf = (port: number) =>
	[
		"process.on('SIGTERM', () => {});",
		`require('node:http').createServer((q, r) => r.end('up')).listen(${port}, '127.0.0.1');`,
	].join("\n");

it("kills a target that goes on past its time after SIGTERM, and is stopped once it is gone", async () => {
	const port = await freePort();
	const started = await launch({
		command: process.execPath,
		args: ["-e", deaf(port)],
		cwd: tmpdir(),
		env: baseEnv(),
		port,
		stopGraceMs: 200,
	});
	if (started.kind !== "running") throw new Error(`refused: ${started.output}`);
	const asked = Date.now();
	await started.stop();
	expect(Date.now() - asked).toBeLessThan(5_000);
	// Nothing answers where it listened.
	await expect(fetch(started.baseUrl, { signal: AbortSignal.timeout(500) })).rejects.toThrow();
});

it("tells what a running target has written so far", async () => {
	const port = await freePort();
	const started = await launch({
		command: process.execPath,
		args: ["-e", `console.log('told'); console.error('warned');\n${deaf(port)}`],
		cwd: tmpdir(),
		env: baseEnv(),
		port,
		stopGraceMs: 200,
	});
	if (started.kind !== "running") throw new Error(`refused: ${started.output}`);
	try {
		expect(started.written?.()).toContain("told");
		expect(started.written?.()).toContain("warned");
	} finally {
		await started.stop();
	}
});

/** A target that ends at once, leaving what it started to write to its output after `ms`, or only hold it open. */
const endsBefore = (ms: number, then: string) =>
	[
		`const late = ${JSON.stringify(`setTimeout(() => { ${then} }, ${ms})`)};`,
		"const child = require('node:child_process').spawn(process.execPath, ['-e', late], { stdio: 'inherit' });",
		"child.on('spawn', () => process.exit(78));",
	].join("\n");
const refusedBy = async (script: string) => {
	const started = await launch({
		command: process.execPath,
		args: ["-e", script],
		cwd: tmpdir(),
		env: baseEnv(),
		port: await freePort(),
	});
	if (started.kind === "running") throw new Error("running");
	return started.output;
};

it("tells of a refused target what is read of its output only after it ended", async () => {
	expect(await refusedBy(endsBefore(300, "console.log('told late')"))).toContain("told late");
});

it("answers a refusal though something holds the ended target's output open", async () => {
	const asked = Date.now();
	await refusedBy(endsBefore(8_000, ""));
	expect(Date.now() - asked).toBeLessThan(5_000);
});
