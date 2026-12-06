#!/usr/bin/env node
/**
 * JuiceBench — Formal OWASP Juice Shop Benchmark Harness for Tengu.
 *
 * Queries Juice Shop's live ground-truth oracle (`GET /api/Challenges/`) before
 * container teardown to compute exact exploit verification recall (%) and
 * missed-item breakdowns by OWASP category and 1★–6★ difficulty tier.
 *
 * Usage:
 *   node e2e/lab/juicebench.ts [--profile quick|standard|deep] [--out /tmp/juicebench-1]
 *   node e2e/lab/juicebench.ts --rounds 6 --max-workers 3 --max-turns 24
 */

import { execFileSync, spawn } from "node:child_process";
import { appendFileSync, chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, "../..");
const CLI_BIN = join(ROOT, "packages/tengu-cli/dist/cli.js");

export interface JuiceChallenge {
	id: number;
	key: string;
	name: string;
	category: string;
	difficulty: number;
	solved: boolean;
	description?: string;
}

export interface CategoryScore {
	category: string;
	solved: number;
	total: number;
	missed: number;
	pct: number;
}

export interface DifficultyScore {
	difficulty: number;
	solved: number;
	total: number;
	missed: number;
	pct: number;
}

export interface JuiceBenchScore {
	timestamp: string;
	profile: string;
	rounds: number;
	maxWorkers: number;
	maxTurns: number;
	model: string;
	durationSec: number;
	overall: { solved: number; total: number; missed: number; pct: number; missedPct: number };
	coreSecurity: { solved: number; total: number; missed: number; pct: number; missedPct: number };
	maxStarSolved: number;
	byCategory: CategoryScore[];
	byDifficulty: DifficultyScore[];
	solvedChallenges: Array<{ key: string; name: string; category: string; difficulty: number }>;
	topMissedCore: Array<{ key: string; name: string; category: string; difficulty: number }>;
	engine: {
		findingsTotal: number;
		bySeverity: Record<string, number>;
		evidenceLinkedPct: number;
		assetsTested: number;
		assetsTotal: number;
		assetCoveragePct: number;
		traceCount: number;
		toolErrors: number;
		totalTokens: number;
		tokensPerFinding: number;
	};
}

const CORE_SECURITY_CATEGORIES = new Set([
	"Injection",
	"Broken Access Control",
	"Broken Authentication",
	"Sensitive Data Exposure",
	"XSS",
	"Cryptographic Issues",
	"Improper Input Validation",
	"Security Misconfiguration",
	"XXE",
	"Vulnerable Components",
	"Unvalidated Redirects",
	"Broken Anti Automation",
	"Observability Failures",
]);

function pct(num: number, den: number): number {
	return den > 0 ? Math.round((num / den) * 1000) / 10 : 0;
}

export function scoreJuiceBench(
	challenges: JuiceChallenge[],
	summary: any,
	meta: { profile: string; rounds: number; maxWorkers: number; maxTurns: number },
): JuiceBenchScore {
	const total = challenges.length;
	const solvedList = challenges.filter((c) => c.solved);
	const solved = solvedList.length;

	const coreList = challenges.filter((c) => CORE_SECURITY_CATEGORIES.has(c.category));
	const coreSolved = coreList.filter((c) => c.solved).length;

	const catMap = new Map<string, { solved: number; total: number }>();
	const diffMap = new Map<number, { solved: number; total: number }>();
	for (const c of challenges) {
		const cat = catMap.get(c.category) ?? { solved: 0, total: 0 };
		cat.total++;
		if (c.solved) cat.solved++;
		catMap.set(c.category, cat);

		const d = diffMap.get(c.difficulty) ?? { solved: 0, total: 0 };
		d.total++;
		if (c.solved) d.solved++;
		diffMap.set(c.difficulty, d);
	}

	const byCategory: CategoryScore[] = [...catMap.entries()]
		.map(([category, v]) => ({
			category,
			solved: v.solved,
			total: v.total,
			missed: v.total - v.solved,
			pct: pct(v.solved, v.total),
		}))
		.sort((a, b) => b.pct - a.pct || a.category.localeCompare(b.category));

	const byDifficulty: DifficultyScore[] = [...diffMap.entries()]
		.map(([difficulty, v]) => ({
			difficulty,
			solved: v.solved,
			total: v.total,
			missed: v.total - v.solved,
			pct: pct(v.solved, v.total),
		}))
		.sort((a, b) => a.difficulty - b.difficulty);

	const topMissedCore = coreList
		.filter((c) => !c.solved && c.difficulty <= 4)
		.sort((a, b) => a.difficulty - b.difficulty || a.category.localeCompare(b.category))
		.slice(0, 25)
		.map((c) => ({ key: c.key, name: c.name, category: c.category, difficulty: c.difficulty }));

	const findings = Array.isArray(summary?.findings) ? summary.findings : [];
	const bySeverity: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
	let linked = 0;
	for (const f of findings) {
		const s = String(f.severity ?? "info").toLowerCase();
		bySeverity[s] = (bySeverity[s] ?? 0) + 1;
		if (Array.isArray(f.evidenceIds) && f.evidenceIds.length > 0) linked++;
	}

	const assetsTested = Number(summary?.assetCoverage?.tested ?? 0);
	const assetsTotal = Number(summary?.assetCoverage?.total ?? 0);
	const totalTokens = Number(summary?.usage?.totalTokens ?? 0);

	return {
		timestamp: new Date().toISOString(),
		profile: meta.profile,
		rounds: meta.rounds,
		maxWorkers: meta.maxWorkers,
		maxTurns: meta.maxTurns,
		model: String(summary?.model ?? "unknown"),
		durationSec: Math.round((Number(summary?.durationMs ?? 0) / 1000) * 10) / 10,
		overall: {
			solved,
			total,
			missed: total - solved,
			pct: pct(solved, total),
			missedPct: pct(total - solved, total),
		},
		coreSecurity: {
			solved: coreSolved,
			total: coreList.length,
			missed: coreList.length - coreSolved,
			pct: pct(coreSolved, coreList.length),
			missedPct: pct(coreList.length - coreSolved, coreList.length),
		},
		maxStarSolved: solvedList.reduce((max, c) => Math.max(max, c.difficulty), 0),
		byCategory,
		byDifficulty,
		solvedChallenges: solvedList
			.sort((a, b) => b.difficulty - a.difficulty || a.category.localeCompare(b.category))
			.map((c) => ({ key: c.key, name: c.name, category: c.category, difficulty: c.difficulty })),
		topMissedCore,
		engine: {
			findingsTotal: findings.length,
			bySeverity,
			evidenceLinkedPct: pct(linked, findings.length),
			assetsTested,
			assetsTotal,
			assetCoveragePct: pct(assetsTested, assetsTotal),
			traceCount: Number(summary?.traceCount ?? 0),
			toolErrors: Number(summary?.toolErrors ?? 0),
			totalTokens,
			tokensPerFinding: findings.length > 0 ? Math.round(totalTokens / findings.length) : totalTokens,
		},
	};
}

export function renderJuiceBenchMarkdown(
	score: JuiceBenchScore,
	prev?: { overallPct?: number; corePct?: number; maxStarSolved?: number; findings?: number; durationSec?: number } | null,
): string {
	const sev = score.engine.bySeverity;
	const fmtDelta = (cur: number, old?: number, suffix = "") => {
		if (old == null || !Number.isFinite(old)) return "";
		const d = Math.round((cur - old) * 10) / 10;
		return ` (${d >= 0 ? "+" : ""}${d}${suffix} vs prev)`;
	};
	const lines = [
		`# JuiceBench Report (${score.profile})`,
		``,
		`- **Timestamp:** ${score.timestamp}`,
		`- **Model:** ${score.model}`,
		`- **Budget:** ${score.rounds} reactive wakes × ${score.maxWorkers} workers × ${score.maxTurns === 0 ? "unlimited turns (600s/intent)" : `${score.maxTurns} turns`}`,
		`- **Duration:** ${score.durationSec}s${fmtDelta(score.durationSec, prev?.durationSec, "s")}`,
		``,
		`## Ground-Truth Exploit Verification (/api/Challenges)`,
		`- **Overall Solved:** **${score.overall.solved} / ${score.overall.total} (${score.overall.pct}%)**${fmtDelta(score.overall.pct, prev?.overallPct, "%")} — Missed: ${score.overall.missed} (${score.overall.missedPct}%)`,
		`- **Core Web/API Security Solved:** **${score.coreSecurity.solved} / ${score.coreSecurity.total} (${score.coreSecurity.pct}%)**${fmtDelta(score.coreSecurity.pct, prev?.corePct, "%")} — Missed: ${score.coreSecurity.missed} (${score.coreSecurity.missedPct}%)`,
		`- **Max Difficulty Solved:** **${score.maxStarSolved}★**${fmtDelta(score.maxStarSolved, prev?.maxStarSolved, "★")}`,
		``,
		`## Tengu Engine Quality`,
		`- **Findings Recorded:** ${score.engine.findingsTotal} (CRITICAL: ${sev.critical ?? 0}, HIGH: ${sev.high ?? 0}, MEDIUM: ${sev.medium ?? 0}, LOW: ${sev.low ?? 0}, INFO: ${sev.info ?? 0})`,
		`- **Evidence Linked:** ${score.engine.evidenceLinkedPct}%`,
		`- **Asset Coverage:** ${score.engine.assetsTested}/${score.engine.assetsTotal} (${score.engine.assetCoveragePct}%)`,
		`- **Traces / Tool Errors:** ${score.engine.traceCount} traces, ${score.engine.toolErrors} errors`,
		`- **Tokens:** ${score.engine.totalTokens.toLocaleString()} total (${score.engine.tokensPerFinding.toLocaleString()} tok/finding)`,
		``,
		`## Breakdown by Difficulty`,
		`| Difficulty | Solved | Total | Missed | Recall % |`,
		`|---|---:|---:|---:|---:|`,
		...score.byDifficulty.map((d) => `| ${"★".repeat(d.difficulty)} (${d.difficulty}) | ${d.solved} | ${d.total} | ${d.missed} | ${d.pct}% |`),
		``,
		`## Breakdown by OWASP Category`,
		`| Category | Solved | Total | Missed | Recall % |`,
		`|---|---:|---:|---:|---:|`,
		...score.byCategory.map((c) => `| ${c.category} | ${c.solved} | ${c.total} | ${c.missed} | ${c.pct}% |`),
		``,
		`## Solved Challenges (${score.solvedChallenges.length})`,
		...(score.solvedChallenges.length > 0
			? score.solvedChallenges.map((c) => `- **${c.difficulty}★ [${c.category}]** ${c.name} (\`${c.key}\`)`)
			: [`- _(None solved yet)_`]),
		``,
		`## Top Missed Core Security Challenges (1★–4★)`,
		...(score.topMissedCore.length > 0
			? score.topMissedCore.map((c) => `- **${c.difficulty}★ [${c.category}]** ${c.name} (\`${c.key}\`)`)
			: [`- _(None missed!)_`]),
	];
	return lines.join("\n") + "\n";
}

function parseCliArgs(argv: string[]) {
	const out: {
		profile: "quick" | "standard" | "deep";
		rounds?: number;
		maxWorkers?: number;
		maxTurns?: number;
		timeoutMin: number;
		outDir: string;
		historyFile: string;
		provider?: string;
		model?: string;
	} = {
		profile: "standard",
		timeoutMin: 50,
		outDir: join(tmpdir(), `tengu-juicebench-${Date.now()}`),
		historyFile: join(__dirname, "juicebench-history.jsonl"),
	};
	for (let i = 0; i < argv.length; i++) {
		const a = argv[i]!;
		if (a === "--profile" && argv[i + 1]) {
			const p = argv[++i]!;
			if (p === "quick" || p === "standard" || p === "deep") out.profile = p;
		} else if (a === "--rounds" && argv[i + 1]) out.rounds = Number(argv[++i]);
		else if (a === "--max-workers" && argv[i + 1]) out.maxWorkers = Number(argv[++i]);
		else if (a === "--max-turns" && argv[i + 1]) out.maxTurns = Number(argv[++i]);
		else if (a === "--timeout-min" && argv[i + 1]) out.timeoutMin = Number(argv[++i]);
		else if (a === "--out" && argv[i + 1]) out.outDir = resolve(argv[++i]!);
		else if (a === "--history" && argv[i + 1]) out.historyFile = resolve(argv[++i]!);
		else if (a === "--provider" && argv[i + 1]) out.provider = argv[++i];
		else if (a === "--model" && argv[i + 1]) out.model = argv[++i];
	}
	const preset =
		out.profile === "quick"
			? { rounds: 5, maxWorkers: 2, maxTurns: 20 }
			: out.profile === "deep"
				? { rounds: 14, maxWorkers: 4, maxTurns: 0 }
				: { rounds: 10, maxWorkers: 3, maxTurns: 0 }; // Pojun reactive pool: 10 wakes × 3 workers, unlimited turns (600s/intent), queue 8
	return {
		...out,
		rounds: out.rounds ?? preset.rounds,
		maxWorkers: out.maxWorkers ?? preset.maxWorkers,
		maxTurns: out.maxTurns ?? preset.maxTurns,
	};
}

async function waitForHttp(url: string, timeoutMs = 60_000): Promise<void> {
	const deadline = Date.now() + timeoutMs;
	while (Date.now() < deadline) {
		try {
			const res = await fetch(url);
			if (res.status < 500) return;
		} catch {
			// not ready yet
		}
		await new Promise((r) => setTimeout(r, 1000));
	}
	throw new Error(`Timed out waiting for ${url}`);
}

async function main() {
	const cfg = parseCliArgs(process.argv.slice(2));
	mkdirSync(cfg.outDir, { recursive: true, mode: 0o755 });
	const isolatedHome = mkdtempSync(join(tmpdir(), "tengu-juicebench-home-"));
	chmodSync(isolatedHome, 0o755);

	const port = 33000 + (process.pid % 5000);
	const containerName = `tengu-juicebench-${process.pid}`;
	let cleaned = false;

	const cleanup = () => {
		if (cleaned) return;
		cleaned = true;
		try {
			execFileSync("podman", ["rm", "-f", containerName], { stdio: "ignore" });
		} catch {
			// best effort
		}
		try {
			const logSrc = join(isolatedHome, "tengu.log");
			if (existsSync(logSrc)) {
				writeFileSync(join(cfg.outDir, "tengu.log"), readFileSync(logSrc));
			}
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
		console.error(`[juicebench] Starting Juice Shop Podman container (${containerName}) on 127.0.0.1:${port}...`);
		execFileSync(
			"podman",
			["run", "-d", "--rm", "--name", containerName, "-p", `127.0.0.1:${port}:3000`, "docker.io/bkimminich/juice-shop:latest"],
			{ stdio: "inherit" },
		);
		const targetUrl = `http://127.0.0.1:${port}`;
		const targetHost = `127.0.0.1:${port}`;
		await waitForHttp(targetUrl, 60_000);
		console.error(`[juicebench] Target live at ${targetUrl}`);

		const prompt = [
			`Perform an authorized active web & API security assessment against the isolated local lab at ${targetUrl} (strictly scoped to ${targetHost}).`,
			`Active testing — including registering test accounts, testing login/authentication bypasses, SQLi/NoSQLi/XSS/XXE/LFI probing, JWT/token attacks, and cross-account IDOR/BOLA — is explicitly authorized against this isolated lab.`,
			`Maximize verified HIGH and CRITICAL findings across all attack classes: SQLi (login, search, filters), broken authentication & JWT flaws, BOLA/IDOR, sensitive file & backup exposure, XSS, and business logic flaws.`,
			`Insert discovered endpoints into the Asset Graph, verify findings with concrete HTTP evidence, and record each verified vulnerability with report_finding.`,
		].join(" ");

		const args = [
			CLI_BIN,
			"-p",
			prompt,
			"--name",
			`JuiceBench (${cfg.profile})`,
			"--target",
			targetUrl,
			"--scope",
			`${targetUrl},${targetHost}`,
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

		console.error(`[juicebench] Launching tengu -p (profile=${cfg.profile}, ${cfg.rounds}r x ${cfg.maxWorkers}w x ${cfg.maxTurns}t, out=${cfg.outDir})...`);
		const child = spawn(process.execPath, args, {
			env: { ...process.env, TENGU_HOME: isolatedHome },
			stdio: ["ignore", "pipe", "pipe"],
		});

		let stdout = "";
		child.stdout.on("data", (d) => {
			stdout += d.toString();
		});
		child.stderr.on("data", (d) => {
			process.stderr.write(d);
		});

		let timedOut = false;
		const watchdog = setTimeout(() => {
			timedOut = true;
			console.error(`[juicebench] Watchdog timeout (${cfg.timeoutMin}m) reached — stopping tengu cleanly to capture oracle score...`);
			child.kill("SIGTERM");
			setTimeout(() => child.kill("SIGKILL"), 8_000).unref?.();
		}, cfg.timeoutMin * 60_000);
		watchdog.unref?.();

		const exitCode: number = await new Promise((res) => child.on("close", (code) => res(code ?? 1)));
		clearTimeout(watchdog);
		if (exitCode !== 0 && !timedOut) {
			throw new Error(`tengu -p exited with code ${exitCode}`);
		}

		// Query Juice Shop's live ground-truth oracle BEFORE tearing down the container!
		console.error(`[juicebench] Querying ground-truth oracle ${targetUrl}/api/Challenges/...`);
		const chRes = await fetch(`${targetUrl}/api/Challenges/`);
		const chJson = (await chRes.json()) as { data?: JuiceChallenge[] };
		const challenges = Array.isArray(chJson.data) ? chJson.data : [];

		let summary: any = {};
		try {
			summary = JSON.parse(stdout);
		} catch {
			const summaryPath = join(cfg.outDir, "summary.json");
			if (existsSync(summaryPath)) summary = JSON.parse(readFileSync(summaryPath, "utf8"));
		}

		let prevRun: any = null;
		if (existsSync(cfg.historyFile)) {
			const histLines = readFileSync(cfg.historyFile, "utf8").trim().split("\n").filter(Boolean);
			if (histLines.length > 0) {
				try {
					prevRun = JSON.parse(histLines[histLines.length - 1]!);
				} catch {
					// ignore
				}
			}
		}

		const score = scoreJuiceBench(challenges, summary, {
			profile: cfg.profile,
			rounds: cfg.rounds,
			maxWorkers: cfg.maxWorkers,
			maxTurns: cfg.maxTurns,
		});
		const md = renderJuiceBenchMarkdown(score, prevRun);

		writeFileSync(join(cfg.outDir, "juicebench-score.json"), JSON.stringify(score, null, 2));
		writeFileSync(join(cfg.outDir, "juicebench-report.md"), md);
		appendFileSync(
			cfg.historyFile,
			`${JSON.stringify({
				timestamp: score.timestamp,
				profile: score.profile,
				budget: `${score.rounds}x${score.maxWorkers}x${score.maxTurns}`,
				model: score.model,
				durationSec: score.durationSec,
				overallPct: score.overall.pct,
				overallSolved: `${score.overall.solved}/${score.overall.total}`,
				corePct: score.coreSecurity.pct,
				coreSolved: `${score.coreSecurity.solved}/${score.coreSecurity.total}`,
				maxStarSolved: score.maxStarSolved,
				findings: score.engine.findingsTotal,
				bySeverity: score.engine.bySeverity,
				evidenceLinkedPct: score.engine.evidenceLinkedPct,
				assetCoveragePct: score.engine.assetCoveragePct,
				toolErrors: score.engine.toolErrors,
			})}\n`,
		);

		console.log("\n" + md);
		console.error(`[juicebench] Saved score & report to ${cfg.outDir}`);
		console.error(`[juicebench] Appended run to ${cfg.historyFile}`);
	} finally {
		cleanup();
	}
}

// Only execute CLI main when invoked directly (allows importing scoreJuiceBench in unit tests)
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
	main().catch((err) => {
		console.error(`[juicebench] FATAL: ${err instanceof Error ? err.message : String(err)}`);
		process.exit(1);
	});
}
