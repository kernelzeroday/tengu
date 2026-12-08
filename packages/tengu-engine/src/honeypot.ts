import { createHash } from "node:crypto";
import type { Api, Model } from "@earendil-works/pi-ai";
import { completeSimple } from "@earendil-works/pi-ai/compat";
import {
	extractHoneypotTokens,
	extractHostFromTarget,
	gatherHoneypotObservation,
	type GatherHoneypotOptions,
	type HoneypotObservation,
	type HoneypotShodanFacts,
	KNOWN_HONEYPOT_TOKENS,
} from "@tengu/ops";
import type { AssetNode, Finding, Severity, TenguStore } from "@tengu/store";

export { extractHoneypotTokens, KNOWN_HONEYPOT_TOKENS };

export type HoneypotVerdict = "clear" | "suspicious" | "likely-honeypot" | "unknown";

export interface HoneypotAssessment {
	host: string;
	score: number; // 0.0 (clear) → 1.0 (very suspicious)
	confidence: number; // 0.0–1.0
	verdict: HoneypotVerdict;
	evidence: string[];
	shodan: HoneypotShodanFacts;
	networkContext?: string;
	routeGuidance: string[];
	suggestedActions: string[];
	source: "llm" | "deterministic-fallback";
	missingSignals?: string[];
	assessedAt: string;
}

export interface HoneypotAssetRiskMetadata {
	score: number;
	confidence: number;
	verdict: HoneypotVerdict;
	evidence: string[];
	networkContext?: string;
	routeGuidance: string[];
	source: "llm" | "deterministic-fallback";
	assessedAt: string;
}

export type HoneypotLlmAssessFn = (
	obs: HoneypotObservation,
	baseline: HoneypotAssessment,
) => Promise<HoneypotAssessment | null>;

export type HoneypotGatherFn = (
	rawTarget: string,
	options?: GatherHoneypotOptions,
) => Promise<HoneypotObservation>;

const VALID_VERDICTS = new Set<HoneypotVerdict>(["clear", "suspicious", "likely-honeypot", "unknown"]);

function clamp01(n: unknown, fallback: number): number {
	const v = Number(n);
	if (!Number.isFinite(v)) return fallback;
	return Math.round(Math.max(0, Math.min(1, v)) * 100) / 100;
}

function normalizeStringArray(raw: unknown, maxItems = 6, maxLen = 200): string[] {
	if (!Array.isArray(raw)) return [];
	return raw
		.map((x) => String(x ?? "").trim())
		.filter(Boolean)
		.slice(0, maxItems)
		.map((s) => s.slice(0, maxLen));
}

function buildNetworkContext(shodan: HoneypotShodanFacts): string | undefined {
	if (!shodan.available) return undefined;
	const parts: string[] = [];
	if (shodan.org) parts.push(shodan.org);
	if (shodan.asn) parts.push(shodan.asn);
	if (shodan.country) parts.push(shodan.country);
	return parts.length > 0 ? parts.join(" / ") : undefined;
}

/**
 * Deterministic scorecard computed from raw observation numbers BEFORE any LLM call.
 * Doubles as both the structured baseline handed to the LLM and the honest fallback
 * when no LLM is available or the LLM call fails/times out.
 */
export function computeDeterministicScorecard(obs: HoneypotObservation): HoneypotAssessment {
	const assessedAt = new Date().toISOString();
	const missing = new Set(obs.missingSignals);
	const coreLegs = ["shodan", "naabu", "http"] as const;
	const availableCoreCount = coreLegs.filter((leg) => !missing.has(leg)).length;
	const networkContext = buildNetworkContext(obs.shodan);

	if (availableCoreCount === 0 && obs.banners.length === 0 && obs.ports.length === 0) {
		const missingList = obs.missingSignals.length > 0 ? obs.missingSignals : ["shodan", "naabu", "http"];
		return {
			host: obs.host,
			score: 0,
			confidence: 0,
			verdict: "unknown",
			evidence: [`Insufficient signals to assess host (missing: ${missingList.join(", ")})`],
			shodan: obs.shodan,
			networkContext,
			routeGuidance: ["Reachability or telemetry unavailable; verify target connectivity before drawing conclusions."],
			suggestedActions: [`Collect direct observations for ${obs.host} (missing: ${missingList.join(", ")})`],
			source: "deterministic-fallback",
			missingSignals: [...missingList],
			assessedAt,
		};
	}

	let score = 0;
	const evidence: string[] = [];

	// 1. Active port breadth
	if (obs.portBreadth.sampleSize > 0) {
		if (obs.portBreadth.ratio >= 0.7) {
			score += 0.35;
			evidence.push(
				`High active port breadth: ${obs.portBreadth.openCount}/${obs.portBreadth.sampleSize} sampled ports open (${Math.round(obs.portBreadth.ratio * 100)}%)`,
			);
		} else if (obs.portBreadth.ratio >= 0.45) {
			score += 0.2;
			evidence.push(
				`Elevated active port breadth: ${obs.portBreadth.openCount}/${obs.portBreadth.sampleSize} sampled ports open (${Math.round(obs.portBreadth.ratio * 100)}%)`,
			);
		} else if (obs.portBreadth.openCount > 0) {
			evidence.push(`Active port scan: ${obs.portBreadth.openCount}/${obs.portBreadth.sampleSize} sampled ports open`);
		}
	}

	// 2. HTTP static-reply ratio
	if (obs.staticReply.totalVariants >= 2 && obs.staticReply.identicalBodies >= 2) {
		const staticRatio = obs.staticReply.identicalBodies / obs.staticReply.totalVariants;
		if (obs.staticReply.identicalBodies >= 3 || staticRatio >= 0.99) {
			score += 0.35;
			evidence.push(
				`Static HTTP reply across ${obs.staticReply.identicalBodies}/${obs.staticReply.totalVariants} distinct paths (statuses: ${obs.staticReply.statuses.join(",")})`,
			);
		} else {
			score += 0.2;
			evidence.push(
				`Repeated identical HTTP body across ${obs.staticReply.identicalBodies}/${obs.staticReply.totalVariants} paths`,
			);
		}
	}

	// 3. Service–port coherence mismatches
	if (obs.coherenceMismatches >= 2) {
		score += 0.25;
		evidence.push(`${obs.coherenceMismatches} service-port coherence mismatches observed`);
	} else if (obs.coherenceMismatches === 1) {
		score += 0.15;
		evidence.push("1 service-port coherence mismatch observed");
	}
	for (const note of obs.serviceCoherence) {
		if (evidence.length >= 6) break;
		if (/mismatch|unexpectedly|identical|expected/i.test(note)) {
			evidence.push(note.slice(0, 160));
		}
	}

	// 4. Passive Shodan breadth & org context
	if (obs.shodan.available) {
		if (obs.shodan.openPorts >= 15) {
			score += 0.25;
			evidence.push(
				`Shodan reports unusually broad exposure (${obs.shodan.openPorts} open ports${networkContext ? `; ${networkContext}` : ""})`,
			);
		} else if (obs.shodan.openPorts >= 8) {
			score += 0.12;
			evidence.push(
				`Shodan reports ${obs.shodan.openPorts} open ports${networkContext ? ` (${networkContext})` : ""}`,
			);
		} else if (networkContext) {
			evidence.push(`Shodan passive context: ${obs.shodan.openPorts} open port(s), ${networkContext}`);
		}
	}

	// 5. Known honeypot fingerprint tokens in banners/bodies/httpx tech/Shodan
	const detectedIocTokens = [
		...new Set([
			...obs.iocKeywords,
			...extractHoneypotTokens(
				[
					...obs.banners.map((b) => `${b.banner} ${b.productHint ?? ""}`),
					...obs.httpBodies,
					...(obs.httpxTech ?? []),
					...obs.serviceCoherence,
					obs.shodan.httpTitle ?? "",
					obs.shodan.rawExcerpt ?? "",
					obs.shodan.org ?? "",
					obs.shodan.os ?? "",
				]
					.filter(Boolean)
					.join("\n"),
			),
		]),
	];
	if (detectedIocTokens.length > 0) {
		score += 0.3;
		evidence.push(`Known honeypot fingerprint token(s) observed: ${detectedIocTokens.slice(0, 5).join(", ")}`);
	}

	score = clamp01(score, 0);

	// Confidence based on signal completeness
	let confidence = availableCoreCount === 3 ? 0.85 : availableCoreCount === 2 ? 0.7 : 0.45;
	if (obs.banners.length > 0 || obs.serviceCoherence.length > 0) {
		confidence = Math.min(0.95, confidence + 0.05);
	}
	confidence = clamp01(confidence, 0.5);

	let verdict: HoneypotVerdict;
	if (score >= 0.7) {
		verdict = "likely-honeypot";
	} else if (score >= 0.4) {
		verdict = "suspicious";
	} else {
		verdict = "clear";
	}

	if (evidence.length === 0) {
		evidence.push(
			`No anomalous port breadth, static-reply deception, or banner mismatches observed across ${availableCoreCount}/3 signal legs`,
		);
	}

	const routeGuidance: string[] = [];
	const suggestedActions: string[] = [];
	if (verdict === "likely-honeypot") {
		routeGuidance.push(
			"Expect deceptive or synthetic responses; do not treat identical HTTP 200 replies or open banners as genuine services.",
			"Consider alternate egress/route or in-network comparison before trusting findings on this host.",
		);
		suggestedActions.push(
			"Require independent behavioral verification before filing vulnerability findings on this host.",
			"Avoid deep credential replay or noisy auth brute-force against suspected deception traps.",
		);
	} else if (verdict === "suspicious") {
		routeGuidance.push(
			"Target shows deception/incoherence signals; cross-check responses across distinct paths and headers.",
		);
		suggestedActions.push(
			"Verify service authenticity with secondary probes before investing heavy worker turns.",
		);
	}

	return {
		host: obs.host,
		score,
		confidence,
		verdict,
		evidence: evidence.slice(0, 6),
		shodan: obs.shodan,
		networkContext,
		routeGuidance,
		suggestedActions,
		source: "deterministic-fallback",
		missingSignals: obs.missingSignals.length > 0 ? [...obs.missingSignals] : undefined,
		assessedAt,
	};
}

const HONEYPOT_SYSTEM_PROMPT = `You are the Tengu Honeypot & Target-Integrity Assessor.
Given deterministic active and passive observations for a single host (port breadth, HTTP static-reply behavior, service-port coherence, banners, Shodan passive org/ASN/country/ports, and any fingerprint tokens) plus a baseline deterministic scorecard, judge whether the host is likely a honeypot, suspicious/deceptive, clear, or unknown.

Guidelines:
- Reason semantically over the observations — consider combinations like external routing to deceptive gateways, broad fake open ports, byte-identical HTTP 200 replies across unrelated paths, mismatched service banners, or known honeypot software fingerprints (Cowrie, Dionaea, Kippo, Conpot, Glastopf, OpenCanary, HFish, T-Pot, etc.).
- Do NOT assume a host is a honeypot solely because of its country or cloud provider; require corroborating behavioral or coherence anomalies.
- Keep evidence items short, verifiable, one-line statements grounded strictly in the provided observations.
- Provide practical, concise route_guidance and suggested_actions for downstream pentest workers.

Respond with STRICT JSON ONLY (no prose outside JSON):
{
  "score": <number 0.0 to 1.0>,
  "confidence": <number 0.0 to 1.0>,
  "verdict": "clear" | "suspicious" | "likely-honeypot" | "unknown",
  "network_context": "<short org/ASN/geo context or null>",
  "evidence": ["<short verifiable observation>", ...],
  "route_guidance": ["<one-line routing/behavior advisory>", ...],
  "suggested_actions": ["<one-line action for workers>", ...]
}`;

/**
 * Parse strict JSON from the LLM honeypot assessor (tolerates markdown fences).
 */
export function parseHoneypotLlmJson(
	text: string,
	obs: HoneypotObservation,
	baseline: HoneypotAssessment,
): HoneypotAssessment | null {
	const fenced = text.match(/```(?:json)?\s*([\s\S]*?)```/i);
	const raw = (fenced ? fenced[1] : text).trim();
	const start = raw.indexOf("{");
	const end = raw.lastIndexOf("}");
	if (start === -1 || end <= start) return null;
	try {
		const parsed = JSON.parse(raw.slice(start, end + 1)) as Record<string, unknown>;
		const rawVerdict = String(parsed.verdict ?? "").toLowerCase().trim() as HoneypotVerdict;
		if (!VALID_VERDICTS.has(rawVerdict)) return null;
		const score = clamp01(parsed.score, baseline.score);
		const confidence = clamp01(parsed.confidence, baseline.confidence);
		const evidence = normalizeStringArray(parsed.evidence, 6, 180);
		const routeGuidance = normalizeStringArray(parsed.route_guidance ?? parsed.routeGuidance, 4, 180);
		const suggestedActions = normalizeStringArray(parsed.suggested_actions ?? parsed.suggestedActions, 4, 180);
		const networkContext =
			typeof parsed.network_context === "string" && parsed.network_context.trim()
				? parsed.network_context.trim().slice(0, 120)
				: typeof parsed.networkContext === "string" && parsed.networkContext.trim()
					? parsed.networkContext.trim().slice(0, 120)
					: baseline.networkContext;

		return {
			host: obs.host,
			score,
			confidence,
			verdict: rawVerdict,
			evidence: evidence.length > 0 ? evidence : baseline.evidence,
			shodan: obs.shodan,
			networkContext,
			routeGuidance: routeGuidance.length > 0 ? routeGuidance : baseline.routeGuidance,
			suggestedActions: suggestedActions.length > 0 ? suggestedActions : baseline.suggestedActions,
			source: "llm",
			missingSignals: obs.missingSignals.length > 0 ? [...obs.missingSignals] : undefined,
			assessedAt: new Date().toISOString(),
		};
	} catch {
		return null;
	}
}

/**
 * Creates an LLM-backed honeypot assessor using `completeSimple` (temperature 0, bounded timeout).
 */
export function createLlmHoneypotAssessor(options: {
	model: Model<Api>;
	apiKey?: string;
	timeoutMs?: number;
}): HoneypotLlmAssessFn {
	const timeoutMs = options.timeoutMs ?? 8_000;
	return async (obs, baseline) => {
		const compactObs = {
			host: obs.host,
			resolvedIp: obs.resolvedIp,
			ports: obs.ports.slice(0, 30),
			portBreadth: obs.portBreadth,
			staticReply: obs.staticReply,
			coherenceMismatches: obs.coherenceMismatches,
			serviceCoherence: obs.serviceCoherence.slice(0, 8),
			banners: obs.banners.slice(0, 6).map((b) => ({ port: b.port, banner: b.banner.slice(0, 120) })),
			iocKeywords: obs.iocKeywords,
			shodan: {
				available: obs.shodan.available,
				openPorts: obs.shodan.openPorts,
				ports: obs.shodan.ports.slice(0, 25),
				org: obs.shodan.org,
				asn: obs.shodan.asn,
				country: obs.shodan.country,
				city: obs.shodan.city,
				httpTitle: obs.shodan.httpTitle,
				os: obs.shodan.os,
				hostnames: obs.shodan.hostnames.slice(0, 8),
			},
			missingSignals: obs.missingSignals,
		};

		const userPrompt = [
			"## Observations",
			"```json",
			JSON.stringify(compactObs, null, 2),
			"```",
			"",
			"## Deterministic Baseline Scorecard",
			`verdict=${baseline.verdict} score=${baseline.score} confidence=${baseline.confidence}`,
			...baseline.evidence.map((e) => `- ${e}`),
		].join("\n");

		try {
			const call = completeSimple(
				options.model,
				{
					systemPrompt: HONEYPOT_SYSTEM_PROMPT,
					messages: [{ role: "user", content: userPrompt, timestamp: Date.now() }],
				},
				{
					apiKey: options.apiKey,
					temperature: 0,
					maxTokens: 550,
				},
			);
			let timer: ReturnType<typeof setTimeout> | undefined;
			const timeout = new Promise<never>((_, reject) => {
				timer = setTimeout(() => reject(new Error("honeypot_llm_timeout")), timeoutMs);
				timer.unref?.();
			});
			try {
				const res = await Promise.race([call, timeout]);
				const text = res.content
					.filter((c): c is { type: "text"; text: string } => c.type === "text")
					.map((c) => c.text)
					.join("\n");
				return parseHoneypotLlmJson(text, obs, baseline);
			} finally {
				if (timer) clearTimeout(timer);
			}
		} catch {
			return null;
		}
	};
}

/**
 * Computes the deterministic scorecard first, then refines via LLM when available
 * and observations contain at least one signal. Always falls back cleanly.
 */
export async function assessHoneypotObservation(
	obs: HoneypotObservation,
	options: { llmAssess?: HoneypotLlmAssessFn } = {},
): Promise<HoneypotAssessment> {
	const baseline = computeDeterministicScorecard(obs);
	if (baseline.verdict === "unknown" && baseline.confidence === 0) {
		return baseline;
	}
	if (!options.llmAssess) {
		return baseline;
	}
	try {
		const llmResult = await options.llmAssess(obs, baseline);
		if (llmResult) return llmResult;
	} catch {
		// Fail-open to deterministic fallback
	}
	return baseline;
}

export interface PropagateHoneypotOptions {
	obs?: HoneypotObservation;
	onFindingRecorded?: (finding: Finding) => void;
	onSuspiciousAssessment?: (assessment: HoneypotAssessment, finding: Finding | null) => void;
}

export interface PropagateHoneypotResult {
	factNodeId: number;
	finding: Finding | null;
	updatedAssetIds: number[];
}

function determineFindingSeverity(assessment: HoneypotAssessment, obs?: HoneypotObservation): Severity {
	const strongStaticReply =
		(obs && obs.staticReply.totalVariants >= 2 && obs.staticReply.identicalBodies >= 2) ||
		assessment.evidence.some((e) => /static.*reply|identical.*body/i.test(e));
	const strongPortBreadth =
		(obs && (obs.portBreadth.ratio >= 0.45 || obs.portBreadth.openCount >= 8 || obs.shodan.openPorts >= 10)) ||
		assessment.shodan.openPorts >= 10 ||
		assessment.evidence.some((e) => /port breadth|open ports/i.test(e));

	if (strongStaticReply && strongPortBreadth) {
		return "medium";
	}
	return "info";
}

/**
 * Propagates a HoneypotAssessment into the Tengu store:
 * 1. Always records a fact node (kind: "fact", workerId: "").
 * 2. Writes `assets.metadata.honeypotRisk` onto matching task assets.
 * 3. On suspicious/likely-honeypot with sufficient confidence, records a deduped `honeypot` finding.
 */
export function propagateHoneypotAssessment(
	store: TenguStore,
	taskId: number,
	assessment: HoneypotAssessment,
	options: PropagateHoneypotOptions = {},
): PropagateHoneypotResult {
	const task = store.getTask(taskId);
	const allAssets = store.listAssets({ taskId });
	const matchedAssets = allAssets.filter((a) => extractHostFromTarget(a.value) === assessment.host);
	const matchedAssetIds = matchedAssets.map((a) => a.id);

	// 1. Always record a fact per host
	const topEvidence = assessment.evidence.slice(0, 2).join("; ") || "no signals";
	const factSummary = `Honeypot assessment [${assessment.host}]: ${assessment.verdict} (score ${assessment.score.toFixed(2)}, conf ${assessment.confidence.toFixed(2)}, ${assessment.source}) — ${topEvidence}`.slice(
		0,
		320,
	);
	const factNode = store.addExplorationNode({
		taskId,
		kind: "fact",
		state: "open",
		summary: factSummary,
		assetIds: matchedAssetIds,
		workerId: "",
		payload: {
			type: "honeypot_assessment",
			host: assessment.host,
			score: assessment.score,
			confidence: assessment.confidence,
			verdict: assessment.verdict,
			evidence: assessment.evidence,
			networkContext: assessment.networkContext,
			routeGuidance: assessment.routeGuidance,
			suggestedActions: assessment.suggestedActions,
			source: assessment.source,
			missingSignals: assessment.missingSignals,
			assessedAt: assessment.assessedAt,
		},
	});

	// 2. Write verdict into matched assets' metadata.honeypotRisk
	const riskMeta: HoneypotAssetRiskMetadata = {
		score: assessment.score,
		confidence: assessment.confidence,
		verdict: assessment.verdict,
		evidence: assessment.evidence.slice(0, 4),
		networkContext: assessment.networkContext,
		routeGuidance: assessment.routeGuidance.slice(0, 3),
		source: assessment.source,
		assessedAt: assessment.assessedAt,
	};
	const updatedAssetIds: number[] = [];
	if (matchedAssets.length > 0) {
		const upserted = store.upsertAssets(
			matchedAssets.map((a) => ({
				companyId: a.companyId ?? task?.companyId ?? null,
				taskId: a.taskId ?? taskId,
				kind: a.kind,
				value: a.value,
				label: a.label,
				metadata: {
					...(a.metadata ?? {}),
					honeypotRisk: riskMeta,
				},
				source: a.source,
			})),
		);
		for (const u of upserted) updatedAssetIds.push(u.id);
	}

	// 3. On suspicious + high-confidence (or likely-honeypot), record a deduped finding
	let finding: Finding | null = null;
	const shouldRecordFinding =
		(assessment.verdict === "likely-honeypot" && assessment.confidence >= 0.4) ||
		(assessment.verdict === "suspicious" && assessment.confidence >= 0.6);

	if (shouldRecordFinding) {
		const fingerprint = createHash("sha256")
			.update(`honeypot|${assessment.host.toLowerCase()}`)
			.digest("hex")
			.slice(0, 24);
		const existing = store
			.listFindings(taskId)
			.find((f) => f.vulnClass === "honeypot" && (f.fingerprint === fingerprint || f.title.toLowerCase().includes(assessment.host.toLowerCase())));

		if (!existing) {
			const severity = determineFindingSeverity(assessment, options.obs);
			const title =
				assessment.verdict === "likely-honeypot"
					? `Likely honeypot / deceptive target detected on ${assessment.host}`
					: `Suspicious / potentially deceptive target behavior on ${assessment.host}`;
			const summary = [
				`Host ${assessment.host} assessed as ${assessment.verdict} (score ${assessment.score.toFixed(2)}, confidence ${assessment.confidence.toFixed(2)}, source: ${assessment.source}).`,
				assessment.networkContext ? `Network context: ${assessment.networkContext}.` : "",
				assessment.evidence.length > 0 ? `Signals: ${assessment.evidence.join("; ")}.` : "",
			]
				.filter(Boolean)
				.join(" ");
			const description = [
				...assessment.evidence.map((e) => `- ${e}`),
				...(assessment.routeGuidance.length > 0
					? ["", "Routing / Behavioral Guidance:", ...assessment.routeGuidance.map((g) => `- ${g}`)]
					: []),
			].join("\n");
			const remediation = assessment.suggestedActions.join("; ");
			const findingNode = store.addExplorationNode({
				taskId,
				kind: "finding",
				state: "open",
				summary: `[${severity.toUpperCase()}] ${title}`,
				assetIds: matchedAssetIds,
				workerId: "",
				payload: {
					vuln_class: "honeypot",
					severity,
					summary,
					host: assessment.host,
					score: assessment.score,
					confidence: assessment.confidence,
					verdict: assessment.verdict,
				},
			});
			finding = store.addFinding({
				taskId,
				nodeId: findingNode.id,
				intentId: null,
				title,
				vulnClass: "honeypot",
				severity,
				status: "open",
				summary,
				description,
				reproduction: `Preflight honeypot observation on ${assessment.host} (${assessment.assessedAt})`,
				remediation,
				evidence: JSON.stringify(
					{
						host: assessment.host,
						score: assessment.score,
						confidence: assessment.confidence,
						verdict: assessment.verdict,
						evidence: assessment.evidence,
						shodan: {
							available: assessment.shodan.available,
							openPorts: assessment.shodan.openPorts,
							org: assessment.shodan.org,
							asn: assessment.shodan.asn,
							country: assessment.shodan.country,
						},
					},
					null,
					2,
				),
				evidenceIds: [],
				assetIds: matchedAssetIds,
				cvss: null,
				cwe: "",
				fingerprint,
			});
			options.onFindingRecorded?.(finding);
		}
		options.onSuspiciousAssessment?.(assessment, finding ?? existing ?? null);
	}

	return {
		factNodeId: factNode.id,
		finding,
		updatedAssetIds,
	};
}

export interface HoneypotRunCallbacks {
	llmAssess?: HoneypotLlmAssessFn;
	onFindingRecorded?: (finding: Finding) => void;
	onSuspiciousAssessment?: (assessment: HoneypotAssessment, finding: Finding | null) => void;
	isCancelled?: () => boolean;
}

/**
 * Per-task honeypot assessment cache & bounded preflight/lazy runner.
 * Ensures each host is assessed at most once per task, never throws,
 * and respects per-host (<=15s) and preflight (<=30s) wall-clock budgets.
 */
export class HoneypotAssessmentManager {
	private readonly assessed = new Map<number, Map<string, HoneypotAssessment>>();
	private readonly inFlight = new Map<number, Set<string>>();
	private readonly gatherFn: HoneypotGatherFn;

	constructor(options: { gatherFn?: HoneypotGatherFn } = {}) {
		this.gatherFn = options.gatherFn ?? gatherHoneypotObservation;
	}

	getCached(taskId: number, rawTarget: string): HoneypotAssessment | undefined {
		const host = extractHostFromTarget(rawTarget);
		if (!host) return undefined;
		return this.assessed.get(taskId)?.get(host);
	}

	isAssessedOrPending(taskId: number, rawTarget: string): boolean {
		const host = extractHostFromTarget(rawTarget);
		if (!host) return true;
		return Boolean(this.assessed.get(taskId)?.has(host) || this.inFlight.get(taskId)?.has(host));
	}

	clearTask(taskId: number): void {
		this.assessed.delete(taskId);
		this.inFlight.delete(taskId);
	}

	async assessHostOnce(
		store: TenguStore,
		taskId: number,
		rawTarget: string,
		options: HoneypotRunCallbacks & { budgetMs?: number; baseUrl?: string } = {},
	): Promise<HoneypotAssessment | null> {
		const host = extractHostFromTarget(rawTarget);
		if (!host) return null;

		let taskCache = this.assessed.get(taskId);
		if (!taskCache) {
			taskCache = new Map();
			this.assessed.set(taskId, taskCache);
		}
		const existing = taskCache.get(host);
		if (existing) return existing;

		let taskInFlight = this.inFlight.get(taskId);
		if (!taskInFlight) {
			taskInFlight = new Set();
			this.inFlight.set(taskId, taskInFlight);
		}
		if (taskInFlight.has(host)) return null;
		taskInFlight.add(host);

		const budgetMs = Math.max(1_000, Math.min(15_000, options.budgetMs ?? 15_000));
		const httpxTech: string[] = [];
		try {
			for (const asset of store.listAssets({ taskId })) {
				if (extractHostFromTarget(asset.value) !== host) continue;
				const meta = asset.metadata as Record<string, unknown> | undefined;
				if (!meta) continue;
				if (Array.isArray(meta.tech)) {
					for (const t of meta.tech) {
						if (typeof t === "string" && t.trim()) httpxTech.push(t.trim());
					}
				} else if (typeof meta.tech === "string" && meta.tech.trim()) {
					httpxTech.push(meta.tech.trim());
				}
				if (typeof meta.webserver === "string" && meta.webserver.trim()) {
					httpxTech.push(meta.webserver.trim());
				}
			}
		} catch {
			// Fail-open if store read fails
		}
		try {
			const obs = await this.gatherFn(rawTarget, {
				budgetMs,
				baseUrl: options.baseUrl ?? (/^https?:\/\//i.test(rawTarget) ? rawTarget : undefined),
				httpxTech: httpxTech.length > 0 ? [...new Set(httpxTech)] : undefined,
			});
			if (options.isCancelled?.()) return null;
			const assessment = await assessHoneypotObservation(obs, { llmAssess: options.llmAssess });
			if (options.isCancelled?.()) return null;
			taskCache.set(host, assessment);
			try {
				propagateHoneypotAssessment(store, taskId, assessment, {
					obs,
					onFindingRecorded: options.onFindingRecorded,
					onSuspiciousAssessment: options.onSuspiciousAssessment,
				});
			} catch {
				// Fail-open if store is closed or unavailable
			}
			return assessment;
		} catch (err) {
			const msg = err instanceof Error ? err.message : String(err);
			const unknownAssessment: HoneypotAssessment = {
				host,
				score: 0,
				confidence: 0,
				verdict: "unknown",
				evidence: [`Honeypot assessment error: ${msg.slice(0, 140)}`],
				shodan: { available: false, ports: [], openPorts: 0, hostnames: [] },
				routeGuidance: [],
				suggestedActions: [`Manual check recommended for ${host} (preflight error)`],
				source: "deterministic-fallback",
				missingSignals: ["error"],
				assessedAt: new Date().toISOString(),
			};
			if (!options.isCancelled?.()) {
				taskCache.set(host, unknownAssessment);
				try {
					propagateHoneypotAssessment(store, taskId, unknownAssessment);
				} catch {
					// Fail-open
				}
			}
			return unknownAssessment;
		} finally {
			taskInFlight.delete(host);
		}
	}

	/**
	 * Bounded preflight across up to 8 unique hosts in the task's asset graph (~30s max).
	 * Fail-open: never throws.
	 */
	async runPreflight(
		store: TenguStore,
		taskId: number,
		options: HoneypotRunCallbacks & { maxHosts?: number; totalBudgetMs?: number; perHostBudgetMs?: number } = {},
	): Promise<HoneypotAssessment[]> {
		const startedAt = Date.now();
		const totalBudgetMs = Math.max(2_000, Math.min(35_000, options.totalBudgetMs ?? 30_000));
		const maxHosts = Math.max(1, Math.min(12, options.maxHosts ?? 8));
		const perHostBudgetMs = Math.max(1_000, Math.min(15_000, options.perHostBudgetMs ?? 15_000));

		let assets: AssetNode[];
		try {
			assets = store.listAssets({ taskId });
		} catch {
			return [];
		}

		const hostMap = new Map<string, string>();
		for (const a of assets) {
			const host = extractHostFromTarget(a.value);
			if (!host) continue;
			if (!hostMap.has(host)) {
				hostMap.set(host, a.value);
			} else if (/^https?:\/\//i.test(a.value) && !/^https?:\/\//i.test(hostMap.get(host)!)) {
				hostMap.set(host, a.value);
			}
		}

		// Opt-out guard for very large host inventories (>20 hosts) unless explicitly capped
		if (hostMap.size === 0 || hostMap.size > 20) return [];

		const targets = [...hostMap.entries()]
			.filter(([host]) => !this.isAssessedOrPending(taskId, host))
			.slice(0, maxHosts);

		const results: HoneypotAssessment[] = [];
		const concurrency = 4;
		for (let i = 0; i < targets.length; i += concurrency) {
			if (options.isCancelled?.()) break;
			const remaining = totalBudgetMs - (Date.now() - startedAt);
			if (remaining < 1_000) break;
			const batch = targets.slice(i, i + concurrency);
			const settled = await Promise.allSettled(
				batch.map(([, rawValue]) =>
					this.assessHostOnce(store, taskId, rawValue, {
						...options,
						budgetMs: Math.min(perHostBudgetMs, remaining),
					}),
				),
			);
			for (const s of settled) {
				if (s.status === "fulfilled" && s.value) results.push(s.value);
			}
		}
		return results;
	}

	/**
	 * Fire-and-forget lazy assessment for newly inserted assets (<=15s per host),
	 * skipping any host already assessed or in-flight for this task.
	 */
	scheduleLazyAssessment(
		store: TenguStore,
		taskId: number,
		assets: AssetNode[],
		options: HoneypotRunCallbacks & { perHostBudgetMs?: number; maxNewHosts?: number } = {},
	): Promise<HoneypotAssessment[]> {
		const maxNewHosts = Math.max(1, Math.min(6, options.maxNewHosts ?? 4));
		const perHostBudgetMs = Math.max(1_000, Math.min(15_000, options.perHostBudgetMs ?? 15_000));
		const newHosts = new Map<string, string>();
		for (const a of assets) {
			const host = extractHostFromTarget(a.value);
			if (!host || this.isAssessedOrPending(taskId, host)) continue;
			if (!newHosts.has(host)) {
				newHosts.set(host, a.value);
			} else if (/^https?:\/\//i.test(a.value) && !/^https?:\/\//i.test(newHosts.get(host)!)) {
				newHosts.set(host, a.value);
			}
			if (newHosts.size >= maxNewHosts) break;
		}
		if (newHosts.size === 0) return Promise.resolve([]);

		return Promise.allSettled(
			[...newHosts.values()].map((rawValue) =>
				this.assessHostOnce(store, taskId, rawValue, {
					...options,
					budgetMs: perHostBudgetMs,
				}),
			),
		)
			.then((settled) =>
				settled
					.filter((s): s is PromiseFulfilledResult<HoneypotAssessment | null> => s.status === "fulfilled")
					.map((s) => s.value)
					.filter((v): v is HoneypotAssessment => v !== null),
			)
			.catch(() => []);
	}
}

interface CompactHostRiskSummary {
	host: string;
	verdict: HoneypotVerdict;
	score: number;
	confidence: number;
	note: string;
	guidance?: string;
}

function collectHostRiskSummaries(store: TenguStore, taskId: number): CompactHostRiskSummary[] {
	const byHost = new Map<string, CompactHostRiskSummary>();

	// 1. Read from assets.metadata.honeypotRisk
	for (const asset of store.listAssets({ taskId })) {
		const risk = (asset.metadata as Record<string, unknown> | undefined)?.honeypotRisk as
			| Partial<HoneypotAssetRiskMetadata>
			| undefined;
		if (!risk || !risk.verdict) continue;
		const host = extractHostFromTarget(asset.value);
		if (!host || byHost.has(host)) continue;
		const evidence = Array.isArray(risk.evidence) ? String(risk.evidence[0] ?? "") : "";
		const guidance = Array.isArray(risk.routeGuidance) ? String(risk.routeGuidance[0] ?? "") : "";
		byHost.set(host, {
			host,
			verdict: VALID_VERDICTS.has(risk.verdict as HoneypotVerdict) ? (risk.verdict as HoneypotVerdict) : "unknown",
			score: clamp01(risk.score, 0),
			confidence: clamp01(risk.confidence, 0),
			note: (risk.networkContext ? `${risk.networkContext}; ` : "") + evidence,
			guidance: guidance || undefined,
		});
	}

	// 2. Supplement from recent honeypot facts (in case host had no matching asset row)
	const facts = store.listExplorationNodes({ taskId, kind: "fact", limit: 40 }).nodes;
	for (const f of facts) {
		const payload = (f.payload ?? {}) as Record<string, unknown>;
		if (payload.type !== "honeypot_assessment") continue;
		const host = typeof payload.host === "string" ? payload.host : "";
		if (!host || byHost.has(host)) continue;
		const verdict = VALID_VERDICTS.has(payload.verdict as HoneypotVerdict)
			? (payload.verdict as HoneypotVerdict)
			: "unknown";
		const ev = Array.isArray(payload.evidence) ? String(payload.evidence[0] ?? "") : "";
		const gd = Array.isArray(payload.routeGuidance) ? String(payload.routeGuidance[0] ?? "") : "";
		const netCtx = typeof payload.networkContext === "string" ? payload.networkContext : "";
		byHost.set(host, {
			host,
			verdict,
			score: clamp01(payload.score, 0),
			confidence: clamp01(payload.confidence, 0),
			note: (netCtx ? `${netCtx}; ` : "") + ev,
			guidance: gd || undefined,
		});
	}

	// Sort most-suspicious first
	const rank: Record<HoneypotVerdict, number> = {
		"likely-honeypot": 0,
		suspicious: 1,
		unknown: 2,
		clear: 3,
	};
	return [...byHost.values()].sort((a, b) => rank[a.verdict] - rank[b.verdict] || b.score - a.score);
}

/**
 * Builds a compact (<=8 lines) per-host honeypot awareness block for Planner/Worker prompts.
 * Returns empty string when no assessments exist yet.
 */
export function buildHoneypotPromptBlock(store: TenguStore, taskId: number): string {
	const summaries = collectHostRiskSummaries(store, taskId);
	if (summaries.length === 0) return "";

	const lines: string[] = ["Target integrity / honeypot preflight (advisory):"];
	const maxHostsToShow = 6;
	for (const s of summaries.slice(0, maxHostsToShow)) {
		const detail = [
			s.note ? s.note.slice(0, 110) : "",
			s.guidance && (s.verdict === "likely-honeypot" || s.verdict === "suspicious")
				? `Guidance: ${s.guidance.slice(0, 100)}`
				: "",
		]
			.filter(Boolean)
			.join(" | ");
		lines.push(
			`- ${s.host}: ${s.verdict} (score ${s.score.toFixed(2)}, conf ${s.confidence.toFixed(2)})${detail ? ` — ${detail}` : ""}`,
		);
	}
	if (summaries.length > maxHostsToShow) {
		lines.push(`- (+${summaries.length - maxHostsToShow} more assessed host(s); inspect via list_assets / list_facts)`);
	}
	return lines.slice(0, 8).join("\n");
}

/**
 * Builds concise one-line Planner nudges for suspicious / likely-honeypot hosts.
 */
export function buildHoneypotNudges(store: TenguStore, taskId: number): string[] {
	const summaries = collectHostRiskSummaries(store, taskId);
	const nudges: string[] = [];
	for (const s of summaries) {
		if (s.verdict !== "suspicious" && s.verdict !== "likely-honeypot") continue;
		const guidance = s.guidance ?? "verify responses independently and expect deceptive/static replies";
		nudges.push(
			`Target-integrity advisory: host ${s.host} rated ${s.verdict} (score ${s.score.toFixed(2)}, conf ${s.confidence.toFixed(2)}) — ${guidance}.`,
		);
		if (nudges.length >= 4) break;
	}
	return nudges;
}
