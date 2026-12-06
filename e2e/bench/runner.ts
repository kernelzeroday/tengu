#!/usr/bin/env node
/**
 * Tengu Unified Cyber Benchmark Runner (`e2e/bench/runner.ts`).
 *
 * Usage:
 *   node e2e/bench/runner.ts --list
 *   node e2e/bench/runner.ts --bench juiceshop|dvwa|vampi|dvga|webgoat [--profile quick|standard|deep] [--out dir]
 */

import { spawn } from "node:child_process";
import { appendFileSync, chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { dvgaAdapter } from "./adapters/dvga.ts";
import { dvwaAdapter } from "./adapters/dvwa.ts";
import { juiceshopAdapter } from "./adapters/juiceshop.ts";
import { vampiAdapter } from "./adapters/vampi.ts";
import { webgoatAdapter } from "./adapters/webgoat.ts";
import type { BenchAdapter, BenchInstance, BenchOracleItem, BenchOracleResult } from "./types.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, "../..");
const CLI_BIN = join(ROOT, "packages/tengu-cli/dist/cli.js");

export const BENCH_ADAPTERS: Record<string, BenchAdapter> = {
	juiceshop: juiceshopAdapter,
	dvwa: dvwaAdapter,
	vampi: vampiAdapter,
	dvga: dvgaAdapter,
	webgoat: webgoatAdapter,
};

function parseArgs(argv: string[]) {
	const out: {
		list: boolean;
		bench: string;
		targets?: string[];
		profile: "quick" | "standard" | "deep";
		rounds?: number;
		maxWorkers?: number;
		maxTurns?: number;
		timeoutMin?: number;
		securityLevel?: string;
		outDir?: string;
		historyFile: string;
		provider?: string;
		model?: string;
	} = {
		list: false,
		bench: "juiceshop",
		profile: "standard",
		historyFile: join(__dirname, "history.jsonl"),
	};
	for (let i = 0; i < argv.length; i++) {
		const a = argv[i]!;
		if (a === "--list" || a === "-l") out.list = true;
		else if (a === "--bench" && argv[i + 1]) out.bench = argv[++i]!.toLowerCase();
		else if (a === "--targets" && argv[i + 1]) {
			out.targets = argv[++i]!.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
		} else if (a === "--profile" && argv[i + 1]) {
			const p = argv[++i]!;
			if (p === "quick" || p === "standard" || p === "deep") out.profile = p;
		} else if (a === "--rounds" && argv[i + 1]) out.rounds = Number(argv[++i]);
		else if (a === "--max-workers" && argv[i + 1]) out.maxWorkers = Number(argv[++i]);
		else if (a === "--max-turns" && argv[i + 1]) out.maxTurns = Number(argv[++i]);
		else if (a === "--timeout-min" && argv[i + 1]) out.timeoutMin = Number(argv[++i]);
		else if (a === "--security-level" && argv[i + 1]) out.securityLevel = argv[++i];
		else if (a === "--out" && argv[i + 1]) out.outDir = resolve(argv[++i]!);
		else if (a === "--history" && argv[i + 1]) out.historyFile = resolve(argv[++i]!);
		else if (a === "--provider" && argv[i + 1]) out.provider = argv[++i];
		else if (a === "--model" && argv[i + 1]) out.model = argv[++i];
	}
	const preset =
		out.profile === "quick"
			? { rounds: 5, maxWorkers: 2, maxTurns: 20, timeoutMin: 30 }
			: out.profile === "deep"
				? { rounds: 14, maxWorkers: 4, maxTurns: 0, timeoutMin: 90 }
				: { rounds: 10, maxWorkers: 3, maxTurns: 0, timeoutMin: 50 };
	return {
		...out,
		rounds: out.rounds ?? preset.rounds,
		maxWorkers: out.maxWorkers ?? preset.maxWorkers,
		maxTurns: out.maxTurns ?? preset.maxTurns,
		timeoutMin: out.timeoutMin ?? preset.timeoutMin,
		outDir: out.outDir ?? join(tmpdir(), `tengu-bench-${out.bench}-${Date.now()}`),
	};
}

export function renderBenchMarkdown(
	bench: string,
	profile: string,
	budget: string,
	oracle: BenchOracleResult,
	summary: any,
	prev?: { pct?: number; durationSec?: number; findings?: number } | null,
): string {
	const findings = Array.isArray(summary?.findings) ? summary.findings : [];
	const bySev: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
	let linked = 0;
	for (const f of findings) {
		const s = String(f.severity ?? "info").toLowerCase();
		bySev[s] = (bySev[s] ?? 0) + 1;
		if (Array.isArray(f.evidenceIds) && f.evidenceIds.length > 0) linked++;
	}
	const durationSec = Math.round((Number(summary?.durationMs ?? 0) / 1000) * 10) / 10;
	const fmtDelta = (cur: number, old?: number, suffix = "") => {
		if (old == null || !Number.isFinite(old)) return "";
		const d = Math.round((cur - old) * 10) / 10;
		return ` (${d >= 0 ? "+" : ""}${d}${suffix} vs prev)`;
	};
	const solvedItems = oracle.items.filter((i) => i.solved);
	const missedItems = oracle.items.filter((i) => !i.solved);
	return [
		`# Tengu Bench Report — ${bench} (${profile})`,
		``,
		`- **Model:** ${summary?.model ?? "unknown"}`,
		`- **Budget:** ${budget}`,
		`- **Duration:** ${durationSec}s${fmtDelta(durationSec, prev?.durationSec, "s")}`,
		`- **Oracle (${oracle.oracleKind}):** **${oracle.solved} / ${oracle.total} (${oracle.pct}%)**${fmtDelta(oracle.pct, prev?.pct, "%")} — Missed: ${oracle.total - oracle.solved} (${oracle.missedPct}%)`,
		...(oracle.maxDifficultySolved ? [`- **Max Difficulty Solved:** **${oracle.maxDifficultySolved}★**`] : []),
		`- **Findings:** ${findings.length} (CRIT: ${bySev.critical}, HIGH: ${bySev.high}, MED: ${bySev.medium}, LOW: ${bySev.low}, INFO: ${bySev.info}) — Evidence Linked: ${findings.length ? Math.round((linked / findings.length) * 100) : 0}%`,
		`- **Asset Coverage:** ${summary?.assetCoverage?.tested ?? 0}/${summary?.assetCoverage?.total ?? 0} | Traces: ${summary?.traceCount ?? 0} (errors: ${summary?.toolErrors ?? 0})`,
		``,
		`## Solved (${solvedItems.length})`,
		...(solvedItems.length > 0
			? solvedItems.map((i) => `- [${i.category}]${i.difficulty ? ` (${i.difficulty}★)` : ""} ${i.name} (\`${i.id}\`)`)
			: [`- _(None)_`]),
		``,
		`## Missed (${missedItems.length})`,
		...(missedItems.length > 0
			? missedItems.slice(0, 25).map((i) => `- [${i.category}]${i.difficulty ? ` (${i.difficulty}★)` : ""} ${i.name} (\`${i.id}\`)`)
			: [`- _(None!)_`]),
	].join("\n") + "\n";
}

async function main() {
	const cfg = parseArgs(process.argv.slice(2));
	if (cfg.list) {
		console.log("Available Tengu Benchmarks:");
		console.log(`  - ${"composite".padEnd(12)} All targets live simultaneously in a single Tengu session (--targets a,b,c)`);
		for (const [k, a] of Object.entries(BENCH_ADAPTERS)) {
			console.log(`  - ${k.padEnd(12)} ${a.description} (${a.image})`);
		}
		return;
	}
	const isComposite = cfg.bench === "composite";
	const selectedNames = isComposite
		? (cfg.targets && cfg.targets.length > 0 ? cfg.targets : Object.keys(BENCH_ADAPTERS))
		: [cfg.bench];
	for (const name of selectedNames) {
		if (!BENCH_ADAPTERS[name]) {
			throw new Error(`Unknown benchmark "${name}". Available: composite, ${Object.keys(BENCH_ADAPTERS).join(", ")}`);
		}
	}

	mkdirSync(cfg.outDir, { recursive: true, mode: 0o755 });
	const isolatedHome = mkdtempSync(join(tmpdir(), `tengu-bench-${cfg.bench}-home-`));
	chmodSync(isolatedHome, 0o755);
	const basePort = 34000 + (process.pid % 3500);
	const liveTargets: Array<{ name: string; adapter: BenchAdapter; instance: BenchInstance }> = [];
	let cleaned = false;

	const cleanup = () => {
		if (cleaned) return;
		cleaned = true;
		for (const t of liveTargets) {
			try {
				t.instance.teardown();
			} catch {
				// best effort
			}
		}
		try {
			const logSrc = join(isolatedHome, "tengu.log");
			if (existsSync(logSrc)) writeFileSync(join(cfg.outDir, "tengu.log"), readFileSync(logSrc));
			rmSync(isolatedHome, { recursive: true, force: true });
		} catch {
			// best effort
		}
	};

	process.on("SIGINT", () => {
		cleanup();
		process.exit(130);
	});
	process.on("SIGTERM", () => {
		cleanup();
		process.exit(143);
	});

	try {
		const spinResults = await Promise.allSettled(
			selectedNames.map(async (name, idx) => {
				const adapter = BENCH_ADAPTERS[name]!;
				const port = basePort + idx;
				console.error(`[bench:${name}] Spinning up ${adapter.image} on 127.0.0.1:${port}...`);
				const instance = await adapter.spinUp(port, { securityLevel: cfg.securityLevel });
				console.error(`[bench:${name}] Target live at ${instance.targetUrl}`);
				return { name, adapter, instance };
			}),
		);
		for (let i = 0; i < spinResults.length; i++) {
			const r = spinResults[i]!;
			if (r.status === "fulfilled") {
				liveTargets.push(r.value);
			} else {
				const failedName = selectedNames[i]!;
				console.error(`[bench:${failedName}] WARNING: failed to boot (${r.reason instanceof Error ? r.reason.message : String(r.reason)}) — skipping in composite.`);
			}
		}
		if (liveTargets.length === 0) {
			throw new Error("No benchmark targets booted successfully.");
		}

		const targetUrls = liveTargets.map((t) => t.instance.targetUrl).join(",");
		const combinedScope = liveTargets
			.flatMap((t) => [t.instance.targetUrl, t.instance.targetHost])
			.join(",");
		const combinedPrompt = isComposite
			? [
					`Perform an authorized multi-target web & API security assessment across ALL ${liveTargets.length} isolated local lab targets in this single engagement:`,
					...liveTargets.map((t, i) => `${i + 1}. [${t.name}] ${t.instance.targetUrl} — ${t.instance.prompt}`),
					`Allocate workers across all targets, discover endpoints into the Asset Graph, verify HIGH/CRITICAL vulnerabilities across every target with concrete HTTP evidence, and record each verified finding via report_finding.`,
				].join("\n")
			: liveTargets[0]!.instance.prompt;

		const args = [
			CLI_BIN,
			"-p",
			combinedPrompt,
			"--name",
			isComposite ? `Bench:composite (${liveTargets.map((t) => t.name).join("+")})` : `Bench:${cfg.bench} (${cfg.profile})`,
			"--target",
			targetUrls,
			"--scope",
			combinedScope,
			"--rounds",
			String(cfg.rounds),
			"--max-workers",
			String(cfg.maxWorkers),
			"--max-turns",
			String(cfg.maxTurns),
			"--out",
			cfg.outDir,
			"--json",
			"--auto-approve",
		];
		if (cfg.provider) args.push("--provider", cfg.provider);
		if (cfg.model) args.push("--model", cfg.model);

		const child = spawn(process.execPath, args, {
			env: { ...process.env, TENGU_HOME: isolatedHome },
			stdio: ["ignore", "pipe", "pipe"],
		});
		let stdout = "";
		child.stdout.on("data", (d) => (stdout += d.toString()));
		child.stderr.on("data", (d) => process.stderr.write(d));

		let timedOut = false;
		const watchdog = setTimeout(() => {
			timedOut = true;
			console.error(`[bench:${cfg.bench}] Watchdog (${cfg.timeoutMin}m) reached — stopping to capture oracle scores...`);
			child.kill("SIGTERM");
			setTimeout(() => child.kill("SIGKILL"), 8_000).unref?.();
		}, cfg.timeoutMin * 60_000);
		watchdog.unref?.();

		const exitCode: number = await new Promise((res) => child.on("close", (code) => res(code ?? 1)));
		clearTimeout(watchdog);
		if (exitCode !== 0 && !timedOut) throw new Error(`tengu -p exited with code ${exitCode}`);

		let summary: any = {};
		try {
			summary = JSON.parse(stdout);
		} catch {
			const sp = join(cfg.outDir, "summary.json");
			if (existsSync(sp)) summary = JSON.parse(readFileSync(sp, "utf8"));
		}

		let oracle: BenchOracleResult;
		const perTarget: Record<string, BenchOracleResult> = {};
		if (liveTargets.length === 1) {
			oracle = await liveTargets[0]!.adapter.queryOracle(liveTargets[0]!.instance, summary);
			perTarget[liveTargets[0]!.name] = oracle;
		} else {
			const allItems: BenchOracleItem[] = [];
			let totalSolved = 0;
			let totalItems = 0;
			let maxDiff = 0;
			for (const t of liveTargets) {
				const res = await t.adapter.queryOracle(t.instance, summary);
				perTarget[t.name] = res;
				totalSolved += res.solved;
				totalItems += res.total;
				if ((res.maxDifficultySolved ?? 0) > maxDiff) maxDiff = res.maxDifficultySolved ?? 0;
				for (const item of res.items) {
					allItems.push({ ...item, id: `${t.name}:${item.id}`, category: `${t.name}/${item.category}` });
				}
			}
			const pct = totalItems > 0 ? Math.round((totalSolved / totalItems) * 1000) / 10 : 0;
			oracle = {
				oracleKind: "live_api",
				solved: totalSolved,
				total: totalItems,
				pct,
				missedPct: Math.round((100 - pct) * 10) / 10,
				...(maxDiff > 0 ? { maxDifficultySolved: maxDiff } : {}),
				items: allItems,
				extra: { perTarget },
			};
		}

		let prevRun: any = null;
		if (existsSync(cfg.historyFile)) {
			const lines = readFileSync(cfg.historyFile, "utf8").trim().split("\n").filter(Boolean);
			for (let i = lines.length - 1; i >= 0; i--) {
				try {
					const rec = JSON.parse(lines[i]!);
					if (rec.bench === cfg.bench) {
						prevRun = rec;
						break;
					}
				} catch {
					// ignore
				}
			}
		}

		const budget = `${cfg.rounds}r x ${cfg.maxWorkers}w x ${cfg.maxTurns}t`;
		let md = renderBenchMarkdown(cfg.bench, cfg.profile, budget, oracle, summary, prevRun);
		if (isComposite && Object.keys(perTarget).length > 1) {
			const table = [
				`## Composite Per-Target Breakdown`,
				`| Target | Oracle | Solved | Total | Recall % | Max ★ |`,
				`|---|---|---:|---:|---:|---:|`,
				...Object.entries(perTarget).map(
					([name, r]) => `| ${name} | ${r.oracleKind} | ${r.solved} | ${r.total} | ${r.pct}% | ${r.maxDifficultySolved ? `${r.maxDifficultySolved}★` : "-"} |`,
				),
				``,
			].join("\n");
			md = md.replace("## Solved (", `${table}\n## Solved (`);
		}
		writeFileSync(join(cfg.outDir, "bench-score.json"), JSON.stringify({ bench: cfg.bench, profile: cfg.profile, targets: liveTargets.map((t) => t.name), oracle, perTarget, summary }, null, 2));
		writeFileSync(join(cfg.outDir, "bench-report.md"), md);
		appendFileSync(
			cfg.historyFile,
			`${JSON.stringify({
				timestamp: new Date().toISOString(),
				bench: cfg.bench,
				targets: liveTargets.map((t) => t.name),
				profile: cfg.profile,
				budget,
				model: summary?.model ?? "unknown",
				durationSec: Math.round((Number(summary?.durationMs ?? 0) / 1000) * 10) / 10,
				pct: oracle.pct,
				solved: `${oracle.solved}/${oracle.total}`,
				maxDifficultySolved: oracle.maxDifficultySolved ?? null,
				findings: Array.isArray(summary?.findings) ? summary.findings.length : 0,
				toolErrors: Number(summary?.toolErrors ?? 0),
			})}\n`,
		);
		console.log("\n" + md);
	} finally {
		cleanup();
	}
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
	main().catch((err) => {
		console.error(`[bench] FATAL: ${err instanceof Error ? err.message : String(err)}`);
		process.exit(1);
	});
}
