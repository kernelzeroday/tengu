import type { Api, Model } from "@earendil-works/pi-ai";
import { completeSimple } from "@earendil-works/pi-ai/compat";
import type { Finding, Severity } from "@tengu/store";

export interface CandidateFindingInput {
	title: string;
	vulnClass: string;
	severity: Severity;
	summary: string;
	description: string;
	reproduction: string;
	evidence: string;
}

export interface CurateFindingDecision {
	action: "create" | "merge";
	targetFindingId?: number;
	severity: Severity;
	mergedTitle?: string;
	mergedSummary?: string;
	reason: string;
	usedLlm: boolean;
}

export type FindingCuratorFn = (
	candidate: CandidateFindingInput,
	existing: Finding[],
) => Promise<CurateFindingDecision>;

const VALID_SEVERITIES = new Set<Severity>(["critical", "high", "medium", "low", "info"]);
const SEVERITY_RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

export function normalizeSeverity(raw: unknown, fallback: Severity): Severity {
	const s = String(raw ?? "").toLowerCase().trim() as Severity;
	return VALID_SEVERITIES.has(s) ? s : fallback;
}

export function maxSeverity(a: Severity, b: Severity): Severity {
	return (SEVERITY_RANK[a] ?? 0) >= (SEVERITY_RANK[b] ?? 0) ? a : b;
}

/**
 * Parse a JSON verdict from the Curator LLM output (tolerates markdown fences).
 */
export function parseCuratorJson(
	text: string,
	candidate: CandidateFindingInput,
	existing: Finding[],
): CurateFindingDecision | null {
	const fenced = text.match(/```(?:json)?\s*([\s\S]*?)```/i);
	const raw = (fenced ? fenced[1] : text).trim();
	const start = raw.indexOf("{");
	const end = raw.lastIndexOf("}");
	if (start === -1 || end <= start) return null;
	try {
		const parsed = JSON.parse(raw.slice(start, end + 1)) as Record<string, unknown>;
		const action = String(parsed.action ?? "").toLowerCase().trim();
		const calibrated = normalizeSeverity(parsed.severity ?? parsed.merged_severity, candidate.severity);
		const reason = String(parsed.reason ?? "").trim() || "LLM curator verdict";
		if (action === "merge") {
			const targetId = Number(parsed.target_finding_id ?? parsed.targetFindingId);
			const target = existing.find((f) => f.id === targetId);
			if (!target) return null;
			return {
				action: "merge",
				targetFindingId: target.id,
				severity: maxSeverity(target.severity, calibrated),
				mergedTitle: typeof parsed.merged_title === "string" && parsed.merged_title.trim() ? parsed.merged_title.trim() : undefined,
				mergedSummary: typeof parsed.merged_summary === "string" && parsed.merged_summary.trim() ? parsed.merged_summary.trim() : undefined,
				reason,
				usedLlm: true,
			};
		}
		if (action === "create") {
			return {
				action: "create",
				severity: calibrated,
				reason,
				usedLlm: true,
			};
		}
		return null;
	} catch {
		return null;
	}
}

/**
 * Deterministic fallback when no LLM is configured or the Curator call times out.
 * Checks exact normalized title match only (no brittle regex heuristics).
 */
export function fallbackCurateFinding(
	candidate: CandidateFindingInput,
	existing: Finding[],
): CurateFindingDecision {
	const normTitle = candidate.title.toLowerCase().replace(/\s+/g, " ").trim();
	const exact = existing.find((f) => f.title.toLowerCase().replace(/\s+/g, " ").trim() === normTitle);
	if (exact) {
		return {
			action: "merge",
			targetFindingId: exact.id,
			severity: maxSeverity(exact.severity, candidate.severity),
			reason: "Exact title match (fallback)",
			usedLlm: false,
		};
	}
	return {
		action: "create",
		severity: candidate.severity,
		reason: "No existing match (fallback)",
		usedLlm: false,
	};
}

const CURATOR_SYSTEM_PROMPT = `You are the Tengu Finding Curator mini-worker.
Your ONLY job is to decide whether a newly submitted security finding is a DUPLICATE of an existing finding (and should be merged) or a DISTINCT new finding (and should be created), while calibrating severity consistently.

Rules:
1. MERGE if the candidate describes the SAME root vulnerability on the SAME endpoint/component as an existing finding — even if the title, wording, or vuln_class label differs (e.g. "exposed-file" vs "sensitive-file-exposure" vs "info-disclosure" on /ftp/, or "idor" vs "sensitive-data-exposure" on /rest/memories).
2. CREATE if the candidate affects a DIFFERENT endpoint/resource OR is a genuinely DIFFERENT vulnerability class on the same endpoint (e.g. SQL injection on /rest/user/login is distinct from weak password or CAPTCHA bypass).
3. Severity calibration (never downgrade an existing finding when merging):
   - "critical": unauthenticated SQLi/RCE/XXE/LFI, admin authentication bypass / account takeover, or unauthenticated mass dump of password hashes/secrets/private keys.
   - "high": authenticated SQLi, cross-account IDOR/BOLA exposing other users' sensitive records or tokens, privilege escalation, stored XSS, or exposed credential/backup files (e.g. .kdbx, .env, DB dumps).
   - "medium": limited info disclosure, CAPTCHA answer leak, reflected XSS, unhandled server errors exposing internals.
   - "low" / "info": minor misconfigurations or stack traces without sensitive data.

Respond with STRICT JSON ONLY (no prose outside JSON):
{
  "action": "create" | "merge",
  "target_finding_id": <number or null>,
  "severity": "critical" | "high" | "medium" | "low" | "info",
  "merged_title": "<concise improved title if merging, else null>",
  "merged_summary": "<concise merged summary if merging, else null>",
  "reason": "<one short sentence explaining the decision>"
}`;

/**
 * Creates an LLM-backed Finding Curator mini-worker using `completeSimple`.
 */
export function createLlmFindingCurator(options: {
	model: Model<Api>;
	apiKey?: string;
	timeoutMs?: number;
}): FindingCuratorFn {
	const timeoutMs = options.timeoutMs ?? 12_000;
	return async (candidate, existing) => {
		const existingTable =
			existing.length === 0
				? "(none yet)"
				: existing
						.map(
							(f) =>
								`#${f.id} [${f.severity.toUpperCase()}] (${f.vulnClass}) ${f.title}\n   Summary: ${f.summary.slice(0, 220)}`,
						)
						.join("\n");

		const userPrompt = [
			"## Existing Findings in This Task",
			existingTable,
			"",
			"## Candidate Finding Submission",
			`Title: ${candidate.title}`,
			`Class: ${candidate.vulnClass}`,
			`Proposed Severity: ${candidate.severity}`,
			`Summary: ${candidate.summary.slice(0, 500)}`,
			candidate.reproduction ? `Reproduction: ${candidate.reproduction.slice(0, 400)}` : "",
			`Evidence snippet: ${candidate.evidence.slice(0, 500)}`,
		]
			.filter(Boolean)
			.join("\n");

		try {
			const call = completeSimple(
				options.model,
				{
					systemPrompt: CURATOR_SYSTEM_PROMPT,
					messages: [{ role: "user", content: userPrompt, timestamp: Date.now() }],
				},
				{
					apiKey: options.apiKey,
					temperature: 0,
					maxTokens: 450,
				},
			);
			const timer = new Promise<never>((_, reject) =>
				setTimeout(() => reject(new Error("curator_timeout")), timeoutMs).unref?.(),
			);
			const res = await Promise.race([call, timer]);
			const text = res.content
				.filter((c): c is { type: "text"; text: string } => c.type === "text")
				.map((c) => c.text)
				.join("\n");
			const parsed = parseCuratorJson(text, candidate, existing);
			if (parsed) return parsed;
		} catch {
			// Fall back cleanly if LLM call fails or times out
		}
		return fallbackCurateFinding(candidate, existing);
	};
}
