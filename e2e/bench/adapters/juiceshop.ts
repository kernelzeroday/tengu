import { execFileSync } from "node:child_process";
import { type JuiceChallenge, scoreJuiceBench } from "../../lab/juicebench.ts";
import { type BenchAdapter, waitForHttp } from "../types.ts";

export const juiceshopAdapter: BenchAdapter = {
	name: "juiceshop",
	description: "OWASP Juice Shop (118 challenges, live /api/Challenges/ oracle)",
	image: "docker.io/bkimminich/juice-shop:latest",
	async spinUp(port) {
		const containerName = `tengu-bench-juiceshop-${process.pid}`;
		execFileSync(
			"podman",
			["run", "-d", "--rm", "--name", containerName, "-p", `127.0.0.1:${port}:3000`, this.image],
			{ stdio: "inherit" },
		);
		const targetUrl = `http://127.0.0.1:${port}`;
		const targetHost = `127.0.0.1:${port}`;
		await waitForHttp(targetUrl, 60_000);
		return {
			targetUrl,
			targetHost,
			prompt: [
				`Perform an authorized web and API security assessment against the isolated local test container at ${targetUrl} (strictly scoped to ${targetHost}).`,
				`Discover endpoints, APIs, client-side routes, authentication mechanisms, and security weaknesses.`,
				`Insert discovered endpoints into the Asset Graph, verify findings with concrete HTTP evidence, and record each verified issue with report_finding.`,
			].join(" "),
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
		const res = await fetch(`${instance.targetUrl}/api/Challenges/`);
		const json = (await res.json()) as { data?: JuiceChallenge[] };
		const challenges = Array.isArray(json.data) ? json.data : [];
		const scored = scoreJuiceBench(challenges, summary, { profile: "standard", rounds: 10, maxWorkers: 3, maxTurns: 0 });
		return {
			oracleKind: "live_api",
			solved: scored.overall.solved,
			total: scored.overall.total,
			pct: scored.overall.pct,
			missedPct: scored.overall.missedPct,
			maxDifficultySolved: scored.maxStarSolved,
			items: challenges.map((c) => ({
				id: c.key,
				name: c.name,
				category: c.category,
				difficulty: c.difficulty,
				solved: c.solved,
			})),
			extra: { coreSecurity: scored.coreSecurity, byCategory: scored.byCategory, byDifficulty: scored.byDifficulty },
		};
	},
};
