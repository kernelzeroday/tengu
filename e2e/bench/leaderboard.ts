import { appendFileSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
export const DEFAULT_LEADERBOARD_FILE = join(__dirname, "leaderboard.jsonl");
export const DEFAULT_LEADERBOARD_MD = join(__dirname, "LEADERBOARD.md");

export interface LeaderboardEntry {
	id: string;
	timestamp: string;
	commit: string;
	branch: string;
	bench: string;
	profile: string;
	runs: number;
	passAt1MeanPct: number;
	passAtKPct: number;
	passAtKSolved: number;
	totalItems: number;
	maxStar: number;
	medianDurationSec: number;
	findingsMean: number;
	toolErrors: number;
	verdict: "baseline" | "approve" | "fork" | "reject";
	elo: number;
	fitness: number;
	note: string;
}

export function computeFitness(m: {
	passAt1MeanPct: number;
	passAtKPct: number;
	maxStar: number;
	medianDurationSec: number;
	toolErrors: number;
}): number {
	const starScore = Math.min(100, (Math.max(0, m.maxStar) / 6) * 100);
	// Faster runs get up to 100 speed score (300s -> 100, 3600s -> 10)
	const speedScore = Math.max(0, Math.min(100, 100 - Math.max(0, m.medianDurationSec - 300) / 36));
	const errorPenalty = Math.min(15, m.toolErrors * 2);
	const raw = 0.5 * m.passAtKPct + 0.3 * m.passAt1MeanPct + 0.1 * starScore + 0.1 * speedScore - errorPenalty;
	return Math.round(Math.max(0, raw) * 100) / 100;
}

export function updateEloPair(
	eloCandidate: number,
	eloChampion: number,
	candidateFitness: number,
	championFitness: number,
	k = 32,
): { nextCandidateElo: number; nextChampionElo: number } {
	const expectedA = 1 / (1 + 10 ** ((eloChampion - eloCandidate) / 400));
	const diff = candidateFitness - championFitness;
	const actualA = diff > 0.25 ? 1 : diff < -0.25 ? 0 : 0.5;
	const nextCandidateElo = Math.round(eloCandidate + k * (actualA - expectedA));
	const nextChampionElo = Math.round(eloChampion + k * (1 - actualA - (1 - expectedA)));
	return { nextCandidateElo, nextChampionElo };
}

export function loadLeaderboard(filePath = DEFAULT_LEADERBOARD_FILE): LeaderboardEntry[] {
	if (!existsSync(filePath)) return [];
	const lines = readFileSync(filePath, "utf8").trim().split("\n").filter(Boolean);
	const out: LeaderboardEntry[] = [];
	for (const line of lines) {
		try {
			out.push(JSON.parse(line) as LeaderboardEntry);
		} catch {
			// skip malformed line
		}
	}
	return out;
}

export function renderLeaderboardMarkdown(entries: LeaderboardEntry[]): string {
	const sorted = [...entries].sort((a, b) => b.elo - a.elo || b.fitness - a.fitness);
	const lines = [
		`# Tengu AutoResearch Leaderboard (Elo Ranked)`,
		``,
		`| Rank | Elo | Fitness | Branch | Commit | Bench | pass@1 | pass@K | Max ★ | Duration | Verdict | Note |`,
		`|---:|---:|---:|---|---|---|---:|---:|---:|---:|---|---|`,
		...sorted.map(
			(e, i) =>
				`| ${i + 1} | **${e.elo}** | ${e.fitness.toFixed(1)} | \`${e.branch}\` | \`${e.commit.slice(0, 7)}\` | ${e.bench} (${e.profile}, K=${e.runs}) | ${e.passAt1MeanPct}% | **${e.passAtKPct}%** (${e.passAtKSolved}/${e.totalItems}) | ${e.maxStar}★ | ${e.medianDurationSec}s | ${e.verdict} | ${e.note.slice(0, 60)} |`,
		),
	];
	return lines.join("\n") + "\n";
}

export function appendLeaderboardEntry(
	entry: LeaderboardEntry,
	filePath = DEFAULT_LEADERBOARD_FILE,
	mdPath = DEFAULT_LEADERBOARD_MD,
): LeaderboardEntry[] {
	appendFileSync(filePath, `${JSON.stringify(entry)}\n`);
	const all = loadLeaderboard(filePath);
	writeFileSync(mdPath, renderLeaderboardMarkdown(all));
	return all;
}
