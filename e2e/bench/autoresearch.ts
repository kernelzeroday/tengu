#!/usr/bin/env node
/**
 * Tengu Leased AutoResearch Optimization Loop (`e2e/bench/autoresearch.ts`).
 *
 * Runs for an operator-approved lease duration (`--lease-hours N`):
 *   1. Evaluates champion baseline (`pass@k`) on containerized composite bench
 *   2. Invokes local reviewer (`inkling-2-mini` via Pi/tengu) to propose 1 atomic diff on `exp/<slug>`
 *   3. Hard gate: `npm run build:tengu && npm run test:tengu`
 *   4. Fast `pass@1` screen -> `pass@K` confirmation
 *   5. Once-per-pass Teacher Gate: `agy -p` (`neon`) -> APPROVE / FORK / REJECT
 *   6. Updates git branches (`bench/champion` or `exp/methodology-*`) + Elo `LEADERBOARD.md`
 *
 * Usage:
 *   node e2e/bench/autoresearch.ts --lease-hours 6 --bench composite --targets juiceshop,dvwa --profile quick --runs 3
 */

import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
	appendLeaderboardEntry,
	computeFitness,
	loadLeaderboard,
	updateEloPair,
	type LeaderboardEntry,
} from "./leaderboard.ts";
import { evaluateWithTeacher } from "./teacher-gate.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, "../..");
const RUNNER = join(__dirname, "runner.ts");

function parseArgs(argv: string[]) {
	const cfg = {
		leaseHours: 4,
		bench: "composite",
		targets: "juiceshop,dvwa,vampi",
		profile: "quick" as "quick" | "standard" | "deep",
		runs: 3,
		screenRuns: 1,
		teacherModel: "neon",
		championBranch: "bench/champion",
		dryRun: false,
	};
	for (let i = 0; i < argv.length; i++) {
		const a = argv[i]!;
		if (a === "--lease-hours" && argv[i + 1]) cfg.leaseHours = Math.max(0.25, Number(argv[++i]) || 4);
		else if (a === "--bench" && argv[i + 1]) cfg.bench = argv[++i]!;
		else if (a === "--targets" && argv[i + 1]) cfg.targets = argv[++i]!;
		else if (a === "--profile" && argv[i + 1]) cfg.profile = argv[++i] as typeof cfg.profile;
		else if (a === "--runs" && argv[i + 1]) cfg.runs = Math.max(1, Number(argv[++i]) || 3);
		else if (a === "--screen-runs" && argv[i + 1]) cfg.screenRuns = Math.max(1, Number(argv[++i]) || 1);
		else if (a === "--teacher-model" && argv[i + 1]) cfg.teacherModel = argv[++i]!;
		else if (a === "--champion-branch" && argv[i + 1]) cfg.championBranch = argv[++i]!;
		else if (a === "--dry-run") cfg.dryRun = true;
	}
	return cfg;
}

function git(args: string[]): string {
	return execFileSync("git", args, { cwd: ROOT, encoding: "utf8" }).trim();
}

function runBenchPassAtK(cfg: ReturnType<typeof parseArgs>, runs: number, outDir: string) {
	mkdirSync(outDir, { recursive: true });
	const args = [
		RUNNER,
		"--bench",
		cfg.bench,
		"--profile",
		cfg.profile,
		"--runs",
		String(runs),
		"--out",
		outDir,
	];
	if (cfg.bench === "composite" && cfg.targets) {
		args.push("--targets", cfg.targets);
	}
	execFileSync(process.execPath, args, { cwd: ROOT, stdio: "inherit" });
	if (runs === 1) {
		const s = JSON.parse(readFileSync(join(outDir, "bench-score.json"), "utf8"));
		return {
			passAt1MeanPct: s.oracle.pct,
			passAtKPct: s.oracle.pct,
			passAtKSolved: s.oracle.solved,
			totalItems: s.oracle.total,
			maxStar: s.oracle.maxDifficultySolved ?? 0,
			medianDurationSec: Math.round((Number(s.summary?.durationMs ?? 0) / 1000) * 10) / 10,
			findingsMean: Array.isArray(s.summary?.findings) ? s.summary.findings.length : 0,
			toolErrors: Number(s.summary?.toolErrors ?? 0),
		};
	}
	const p = JSON.parse(readFileSync(join(outDir, "pass-at-k.json"), "utf8"));
	const durations = (p.trials as Array<{ durationSec: number }>).map((t) => t.durationSec).sort((a, b) => a - b);
	const medianDurationSec = durations[Math.floor(durations.length / 2)] ?? 0;
	const findingsMean =
		Math.round(((p.trials as Array<{ findings: number }>).reduce((acc, t) => acc + t.findings, 0) / p.trials.length) * 10) / 10;
	return {
		passAt1MeanPct: p.passAt1MeanPct,
		passAtKPct: p.passAtKPct,
		passAtKSolved: p.passAtKSolved,
		totalItems: p.totalItems,
		maxStar: p.maxStar ?? 0,
		medianDurationSec,
		findingsMean,
		toolErrors: 0,
	};
}

async function main() {
	const cfg = parseArgs(process.argv.slice(2));
	const leaseStartMs = Date.now();
	const leaseExpiresAt = leaseStartMs + cfg.leaseHours * 3_600_000;
	const workRoot = join(tmpdir(), `tengu-autoresearch-${Date.now()}`);
	mkdirSync(workRoot, { recursive: true });

	console.error(
		`[autoresearch] Starting leased loop: ${cfg.leaseHours}h lease (until ${new Date(leaseExpiresAt).toISOString()}), bench=${cfg.bench}, runs=${cfg.runs}, teacher=${cfg.teacherModel}`,
	);
	if (cfg.dryRun) {
		console.log(JSON.stringify({ dryRun: true, cfg, leaseExpiresAt: new Date(leaseExpiresAt).toISOString() }, null, 2));
		return;
	}

	// Ensure clean working tree and champion branch
	const dirty = git(["status", "--porcelain"]);
	if (dirty) {
		throw new Error("Working tree is dirty — commit or stash changes before starting AutoResearch loop.");
	}
	const existingBranches = git(["branch", "--list", cfg.championBranch]);
	if (!existingBranches) {
		git(["checkout", "-b", cfg.championBranch]);
	} else {
		git(["checkout", cfg.championBranch]);
	}

	const entries = loadLeaderboard();
	let championEntry = entries.filter((e) => e.branch === cfg.championBranch).slice(-1)[0] ?? null;
	if (!championEntry) {
		console.error(`[autoresearch] Evaluating baseline champion on ${cfg.championBranch}...`);
		const metrics = runBenchPassAtK(cfg, cfg.runs, join(workRoot, "baseline"));
		const fitness = computeFitness(metrics);
		championEntry = {
			id: `base-${Date.now()}`,
			timestamp: new Date().toISOString(),
			commit: git(["rev-parse", "HEAD"]),
			branch: cfg.championBranch,
			bench: cfg.bench,
			profile: cfg.profile,
			runs: cfg.runs,
			...metrics,
			verdict: "baseline",
			elo: 1500,
			fitness,
			note: "Initial champion baseline",
		};
		appendLeaderboardEntry(championEntry);
	}

	let iter = 0;
	let teacherHint = "";
	while (Date.now() < leaseExpiresAt - 15 * 60_000) {
		iter++;
		const expBranch = `exp/${new Date().toISOString().replace(/[:.]/g, "-").slice(0, 16)}-iter${iter}`;
		console.error(`\n[autoresearch] ═══ Iteration ${iter} (${expBranch}) ═══`);
		git(["checkout", "-b", expBranch, cfg.championBranch]);

		// Step 1: Ask local reviewer (Pi/agy or operator-configured proposer) to propose 1 atomic improvement
		const iterDir = join(workRoot, `iter-${iter}`);
		mkdirSync(iterDir, { recursive: true });
		const proposerPrompt = [
			`You are improving Tengu's autonomous pentesting harness/prompts on branch ${expBranch}.`,
			`Current champion metrics: pass@1=${championEntry.passAt1MeanPct}%, pass@${cfg.runs}=${championEntry.passAtKPct}%, maxStar=${championEntry.maxStar}★, duration=${championEntry.medianDurationSec}s.`,
			teacherHint ? `Teacher guidance from previous iteration: ${teacherHint}` : "",
			`Make ONE small, clean, general-purpose improvement to packages/tengu-engine/src/prompts.ts, orchestrator.ts, or tools.ts (never hardcode target names). Do not touch tests unless adding a unit test for your change.`,
		]
			.filter(Boolean)
			.join("\n");
		writeFileSync(join(iterDir, "proposer-prompt.txt"), proposerPrompt);

		try {
			execFileSync("agy", ["-p", proposerPrompt], { cwd: ROOT, stdio: "inherit", timeout: 300_000 });
		} catch (err) {
			console.error(`[autoresearch] Proposer failed on iter ${iter}: ${err instanceof Error ? err.message : String(err)}`);
			git(["reset", "--hard", cfg.championBranch]);
			git(["checkout", cfg.championBranch]);
			continue;
		}

		const diff = git(["diff"]);
		if (!diff.trim()) {
			console.error(`[autoresearch] Iter ${iter} produced no diff — skipping.`);
			git(["checkout", cfg.championBranch]);
			continue;
		}

		// Step 2: Build & unit-test gate (must be 100% green)
		try {
			execFileSync("npm", ["run", "build:tengu"], { cwd: ROOT, stdio: "inherit" });
			execFileSync("npm", ["run", "test:tengu"], { cwd: ROOT, stdio: "inherit" });
		} catch {
			console.error(`[autoresearch] Iter ${iter} failed build/tests — rolling back.`);
			git(["reset", "--hard", cfg.championBranch]);
			git(["checkout", cfg.championBranch]);
			continue;
		}

		git(["add", "-A"]);
		git(["commit", "-m", `exp(autoresearch): iteration ${iter} candidate`]);
		const candCommit = git(["rev-parse", "HEAD"]);

		// Step 3: Fast pass@1 screen -> full pass@K confirmation
		const screenMetrics = runBenchPassAtK(cfg, cfg.screenRuns, join(iterDir, "screen"));
		const screenFitness = computeFitness(screenMetrics);
		let finalMetrics = screenMetrics;
		let finalRuns = cfg.screenRuns;
		if (cfg.runs > cfg.screenRuns && screenFitness >= championEntry.fitness - 2.0) {
			finalMetrics = runBenchPassAtK(cfg, cfg.runs, join(iterDir, "confirm"));
			finalRuns = cfg.runs;
		}
		const candFitness = computeFitness(finalMetrics);

		// Step 4: Teacher Gate (agy -p --model neon, once per pass)
		const verdict = evaluateWithTeacher({
			diff: git(["diff", `${cfg.championBranch}..HEAD`]),
			championMetrics: { ...championEntry },
			candidateMetrics: { ...finalMetrics, fitness: candFitness },
			teacherModel: cfg.teacherModel,
		});
		teacherHint = verdict.nextHint;

		const { nextCandidateElo, nextChampionElo } = updateEloPair(
			1500,
			championEntry.elo,
			candFitness,
			championEntry.fitness,
		);
		championEntry.elo = nextChampionElo;

		const candEntry: LeaderboardEntry = {
			id: `iter-${iter}-${Date.now()}`,
			timestamp: new Date().toISOString(),
			commit: candCommit,
			branch: expBranch,
			bench: cfg.bench,
			profile: cfg.profile,
			runs: finalRuns,
			...finalMetrics,
			verdict: verdict.decision,
			elo: nextCandidateElo,
			fitness: candFitness,
			note: verdict.eloNote,
		};
		appendLeaderboardEntry(candEntry);

		if (verdict.decision === "approve") {
			console.error(`[autoresearch] APPROVED ${expBranch} (Elo ${nextCandidateElo}) — promoting to ${cfg.championBranch}`);
			git(["checkout", cfg.championBranch]);
			git(["merge", "--ff-only", expBranch]);
			championEntry = { ...candEntry, branch: cfg.championBranch };
		} else if (verdict.decision === "fork") {
			const forkName = `exp/methodology-${iter}-${candCommit.slice(0, 7)}`;
			git(["branch", "-m", expBranch, forkName]);
			console.error(`[autoresearch] FORKED methodology branch ${forkName} (Elo ${nextCandidateElo})`);
			git(["checkout", cfg.championBranch]);
		} else {
			console.error(`[autoresearch] REJECTED ${expBranch} (Elo ${nextCandidateElo}) — resetting to ${cfg.championBranch}`);
			git(["checkout", cfg.championBranch]);
		}
	}

	console.error(`[autoresearch] Lease expired cleanly after ${iter} iteration(s). Leaderboard updated.`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
	main().catch((err) => {
		console.error(`[autoresearch] FATAL: ${err instanceof Error ? err.message : String(err)}`);
		process.exit(1);
	});
}
