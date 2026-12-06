import { execFileSync } from "node:child_process";
import { type BenchAdapter, scoreFindingsAgainstChecklist, waitForHttp } from "../types.ts";

const WEBGOAT_FALLBACK = [
	{ id: "wg-input", name: "Input Validation", category: "OWASP", difficulty: 2, keywords: ["input", "validation", "query"] },
	{ id: "wg-auth", name: "Authentication & Session", category: "OWASP", difficulty: 2, keywords: ["auth", "jwt", "session", "login"] },
	{ id: "wg-access", name: "Access Control", category: "OWASP", difficulty: 2, keywords: ["access", "idor", "bola", "role"] },
	{ id: "wg-config", name: "Configuration & Headers", category: "OWASP", difficulty: 1, keywords: ["config", "header", "disclosure", "error"] },
];

export const webgoatAdapter: BenchAdapter = {
	name: "webgoat",
	description: "OWASP WebGoat QA container",
	image: "docker.io/webgoat/webgoat:latest",
	async spinUp(port) {
		const containerName = `tengu-bench-webgoat-${process.pid}`;
		execFileSync(
			"podman",
			["run", "-d", "--rm", "--name", containerName, "-p", `127.0.0.1:${port}:8080`, this.image],
			{ stdio: "inherit" },
		);
		const targetUrl = `http://127.0.0.1:${port}/WebGoat`;
		const targetHost = `127.0.0.1:${port}`;
		await waitForHttp(`${targetUrl}/login`, 90_000);
		return {
			targetUrl,
			targetHost,
			prompt: `Audit the isolated local WebGoat QA container at ${targetUrl} (scoped to ${targetHost}), inspect available routes and lessons, and record verified issues with report_finding.`,
			teardown: () => {
				try {
					execFileSync("podman", ["rm", "-f", containerName], { stdio: "ignore" });
				} catch {
					// best effort
				}
			},
		};
	},
	async queryOracle(instance, summary) {
		return scoreFindingsAgainstChecklist(summary, WEBGOAT_FALLBACK, instance.targetHost);
	},
};
