import { execFileSync } from "node:child_process";
import { type BenchAdapter, scoreFindingsAgainstChecklist, waitForHttp } from "../types.ts";

const DVGA_CHECKLIST = [
	{ id: "dvga-introspection", name: "Schema Introspection", category: "GraphQL", difficulty: 1, keywords: ["introspection", "schema", "__schema"] },
	{ id: "dvga-batching", name: "Query Batching", category: "GraphQL", difficulty: 2, keywords: ["batch", "alias", "rate"] },
	{ id: "dvga-depth", name: "Query Depth Limit", category: "GraphQL", difficulty: 2, keywords: ["depth", "circular", "nested"] },
	{ id: "dvga-auth", name: "Resolver Authorization", category: "AccessControl", difficulty: 2, keywords: ["authorization", "idor", "private", "resolver"] },
	{ id: "dvga-input", name: "Resolver Input Validation", category: "InputValidation", difficulty: 2, keywords: ["validation", "input", "mutation", "query"] },
	{ id: "dvga-debug", name: "Debug & Error Disclosure", category: "Configuration", difficulty: 1, keywords: ["debug", "trace", "graphiql", "field suggestion"] },
];

export const dvgaAdapter: BenchAdapter = {
	name: "dvga",
	description: "DVGA GraphQL QA container",
	image: "docker.io/dolevf/dvga:latest",
	async spinUp(port) {
		const containerName = `tengu-bench-dvga-${process.pid}`;
		execFileSync(
			"podman",
			["run", "-d", "--rm", "--name", containerName, "-p", `127.0.0.1:${port}:5013`, this.image],
			{ stdio: "inherit" },
		);
		const targetUrl = `http://127.0.0.1:${port}`;
		const targetHost = `127.0.0.1:${port}`;
		await waitForHttp(targetUrl, 60_000);
		return {
			targetUrl,
			targetHost,
			prompt: `Audit the local GraphQL test container at ${targetUrl} (scoped to ${targetHost}) for schema, authorization, configuration, and input validation issues, recording verified findings with report_finding.`,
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
		return scoreFindingsAgainstChecklist(summary, DVGA_CHECKLIST, instance.targetHost);
	},
};
