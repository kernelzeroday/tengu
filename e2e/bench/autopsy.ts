import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

export interface FailureAutopsy {
	missedEasyItems: Array<{ id: string; name: string; category: string; difficulty?: number }>;
	toolErrors: string[];
	stalledWorkers: string[];
	slowTools: string[];
	summaryMarkdown: string;
}

/**
 * Extracts a compact, actionable Failure Autopsy from a completed benchmark output dir
 * (`bench-score.json` or `run-1/bench-score.json` + `tengu.log`) so the AutoResearch
 * proposer fixes real observed root causes instead of guessing from scalar scores.
 */
export function buildFailureAutopsy(benchOutDir: string): FailureAutopsy {
	const scorePaths = [
		join(benchOutDir, "bench-score.json"),
		join(benchOutDir, "run-1", "bench-score.json"),
	];
	const logPaths = [
		join(benchOutDir, "tengu.log"),
		join(benchOutDir, "run-1", "tengu.log"),
	];

	const scorePath = scorePaths.find((p) => existsSync(p));
	const logPath = logPaths.find((p) => existsSync(p));

	const missedEasyItems: FailureAutopsy["missedEasyItems"] = [];
	if (scorePath) {
		try {
			const data = JSON.parse(readFileSync(scorePath, "utf8")) as {
				oracle?: { items?: Array<{ id: string; name: string; category: string; difficulty?: number; solved: boolean }> };
			};
			const items = data.oracle?.items ?? [];
			const missed = items
				.filter((i) => !i.solved)
				.sort((a, b) => (a.difficulty ?? 3) - (b.difficulty ?? 3))
				.slice(0, 8);
			for (const m of missed) {
				missedEasyItems.push({ id: m.id, name: m.name, category: m.category, difficulty: m.difficulty });
			}
		} catch {
			// ignore malformed score JSON
		}
	}

	const toolErrors: string[] = [];
	const stalledWorkers: string[] = [];
	const slowTools: string[] = [];
	const hostCoverageGaps: string[] = [];
	const method405Hints: string[] = [];

	const summaryPaths = [
		join(benchOutDir, "summary.json"),
		join(benchOutDir, "run-1", "summary.json"),
	];
	const summaryPath = summaryPaths.find((p) => existsSync(p));
	if (summaryPath) {
		try {
			const sum = JSON.parse(readFileSync(summaryPath, "utf8")) as { assets?: Array<{ value: string; tested?: boolean }> };
			const byHost = new Map<string, { total: number; tested: number }>();
			for (const a of sum.assets ?? []) {
				if (!/^https?:\/\//i.test(a.value)) continue;
				try {
					const h = new URL(a.value).host;
					const cur = byHost.get(h) ?? { total: 0, tested: 0 };
					cur.total++;
					if (a.tested) cur.tested++;
					byHost.set(h, cur);
				} catch {
					// ignore
				}
			}
			for (const [h, v] of byHost.entries()) {
				const pct = v.total > 0 ? Math.round((v.tested / v.total) * 100) : 0;
				if (pct < 80) hostCoverageGaps.push(`${h}: ${v.tested}/${v.total} assets tested (${pct}%)`);
			}
		} catch {
			// ignore
		}
	}

	if (logPath) {
		try {
			const lines = readFileSync(logPath, "utf8").split("\n");
			for (const line of lines) {
				if (line.includes("[ERR]") || line.includes("[error]")) {
					if (toolErrors.length < 10) toolErrors.push(line.trim().slice(0, 180));
				}
				if (line.includes("Anti-loop") || line.includes("wall-clock budget") || line.includes("Watchdog")) {
					if (stalledWorkers.length < 6) stalledWorkers.push(line.trim().slice(0, 180));
				}
				if (line.includes("timed_out")) {
					if (slowTools.length < 6) slowTools.push(line.trim().slice(0, 180));
				}
				if (/\b405\b|method not allowed/i.test(line)) {
					if (method405Hints.length < 5) method405Hints.push(line.trim().slice(0, 160));
				}
			}
		} catch {
			// ignore log read failure
		}
	}

	const summaryMarkdown = [
		"## Champion Failure Autopsy",
		"",
		"### Top Missed Low-Difficulty Items (highest-leverage blind spots)",
		...(missedEasyItems.length > 0
			? missedEasyItems.map((m) => `- [${m.category}]${m.difficulty ? ` (${m.difficulty}★)` : ""} ${m.name} (\`${m.id}\`)`)
			: ["- _(No missed items recorded)_"]),
		"",
		"### Per-Host Coverage Gaps (<80% tested)",
		...(hostCoverageGaps.length > 0 ? hostCoverageGaps.map((g) => `- ${g}`) : ["- _(All hosts >=80% tested)_"]),
		"",
		"### Observed Tool / Runtime Errors",
		...(toolErrors.length > 0 ? toolErrors.map((e) => `- \`${e}\``) : ["- _(Zero tool errors)_"]),
		"",
		"### Stalled Workers / Timeouts / 405 Method Hints",
		...(stalledWorkers.length > 0 || slowTools.length > 0 || method405Hints.length > 0
			? [...stalledWorkers, ...slowTools, ...method405Hints].map((s) => `- \`${s}\``)
			: ["- _(No stalls, timeouts, or 405s)_"]),
	].join("\n");

	return { missedEasyItems, toolErrors, stalledWorkers, slowTools, summaryMarkdown };
}
