import { execFileSync } from "node:child_process";

export interface TeacherGateInput {
	diff: string;
	championMetrics: Record<string, unknown>;
	candidateMetrics: Record<string, unknown>;
	teacherModel?: string;
	timeoutMs?: number;
}

export interface TeacherVerdict {
	decision: "approve" | "fork" | "reject";
	eloNote: string;
	nextHint: string;
	usedTeacher: boolean;
}

export function parseTeacherVerdict(text: string): TeacherVerdict | null {
	const fenced = text.match(/```(?:json)?\s*([\s\S]*?)```/i);
	const raw = (fenced ? fenced[1] : text).trim();
	const start = raw.indexOf("{");
	const end = raw.lastIndexOf("}");
	if (start === -1 || end <= start) return null;
	try {
		const p = JSON.parse(raw.slice(start, end + 1)) as Record<string, unknown>;
		const dec = String(p.decision ?? "").toLowerCase().trim();
		if (dec !== "approve" && dec !== "fork" && dec !== "reject") return null;
		return {
			decision: dec,
			eloNote: String(p.elo_note ?? p.note ?? "").trim() || "Teacher verdict",
			nextHint: String(p.next_hint ?? "").trim(),
			usedTeacher: true,
		};
	} catch {
		return null;
	}
}

/**
 * Invokes `agy -p` (once per optimization pass) with the configured teacher/guide model
 * (default: `neon`) to review the git diff + before/after pass@k benchmark results
 * and issue an APPROVE / FORK / REJECT decision.
 */
export function evaluateWithTeacher(input: TeacherGateInput): TeacherVerdict {
	const model = input.teacherModel ?? "neon";
	const timeoutMs = input.timeoutMs ?? 120_000;
	const prompt = [
		"You are the Tengu AutoResearch Teacher & Benchmark Gate.",
		"Review this single candidate harness/prompt diff and its before/after pass@k benchmark metrics.",
		"",
		"Rules:",
		"1. APPROVE if the change is general-purpose (no target-specific hacks or hardcoding) AND measurably improves pass@k recall, max difficulty solved, or speed without increasing tool errors.",
		"2. FORK if the change is a distinct methodology that improves one axis (e.g. much faster or higher max difficulty) while trading off another — worth keeping as a named methodology branch.",
		"3. REJECT if it regresses recall/reliability, adds target-specific hardcoding/cheating, or shows no meaningful gain.",
		"",
		"## Champion Metrics",
		"```json",
		JSON.stringify(input.championMetrics, null, 2),
		"```",
		"",
		"## Candidate Metrics",
		"```json",
		JSON.stringify(input.candidateMetrics, null, 2),
		"```",
		"",
		"## Candidate Git Diff",
		"```diff",
		input.diff.slice(0, 12_000),
		"```",
		"",
		'Respond with STRICT JSON ONLY: {"decision":"approve"|"fork"|"reject","elo_note":"<short reason>","next_hint":"<one concrete improvement idea for next iteration>"}',
	].join("\n");

	try {
		const out = execFileSync("agy", ["-p", prompt, "--model", model], {
			encoding: "utf8",
			timeout: timeoutMs,
			stdio: ["ignore", "pipe", "pipe"],
		});
		const parsed = parseTeacherVerdict(out);
		if (parsed) return parsed;
	} catch {
		// Fall back to deterministic fitness comparison if agy CLI is unavailable
	}

	const champFit = Number(input.championMetrics.fitness ?? 0);
	const candFit = Number(input.candidateMetrics.fitness ?? 0);
	if (candFit > champFit + 0.5) {
		return {
			decision: "approve",
			eloNote: `Fallback fitness win (${candFit.toFixed(1)} vs ${champFit.toFixed(1)})`,
			nextHint: "",
			usedTeacher: false,
		};
	}
	return {
		decision: "reject",
		eloNote: `Fallback fitness no-gain (${candFit.toFixed(1)} vs ${champFit.toFixed(1)})`,
		nextHint: "",
		usedTeacher: false,
	};
}
