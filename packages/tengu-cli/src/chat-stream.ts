import { wrapTextWithAnsi } from "@earendil-works/pi-tui";
import type { AgentCardPayload } from "@tengu/engine";
import { renderAgentCard, renderMarkdown, theme } from "./tui-theme.ts";

const SPINNER_FRAMES = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const SHIMMER_BAND = 4.0;
const MAX_BACKOFF_MS = 30_000;

export type RgbColor = readonly [number, number, number];
export type ChatPhase = "idle" | "prefill" | "retrying" | "thinking" | "tool" | "streaming";

export interface RetryState {
	attempt: number;
	max: number;
	retryAtMs: number;
	reason: string;
}

export interface PromptProgressInfo {
	processed: number;
	total: number;
	cache: number;
	timeMs: number;
}

export function formatCompactCount(n: number): string {
	if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1).replace(/\.0$/, "")}M`;
	if (n >= 10_000) return `${Math.round(n / 1000)}k`;
	if (n >= 1_000) return `${(n / 1000).toFixed(1).replace(/\.0$/, "")}k`;
	return String(Math.max(0, Math.round(n)));
}

/**
 * Sparkle-parity prefill progress label: e.g. `Prefilling 42% (83k/197k), 12k cached`.
 */
export function formatPromptProgressLabel(p: PromptProgressInfo): string {
	const total = Math.max(1, p.total);
	const processed = Math.min(Math.max(0, p.processed), total);
	const pct = Math.floor((processed * 100) / total);
	let label = `Prefilling ${pct}% (${formatCompactCount(processed)}/${formatCompactCount(total)})`;
	if (p.cache > 0) {
		label += `, ${formatCompactCount(p.cache)} cached`;
	}
	return label;
}

export interface InlineToolEvent {
	name: string;
	argsPreview: string;
	status: "running" | "done" | "error";
	startedAt: number;
	durationMs: number | null;
}

/**
 * Sparkle-parity spinner frame from a monotonic frame counter (deterministic in tests).
 */
export function spinnerFrame(frame: number): string {
	return SPINNER_FRAMES[Math.abs(Math.floor(frame)) % SPINNER_FRAMES.length]!;
}

function mixChannel(low: number, high: number, amount: number): number {
	return Math.round(low + (high - low) * Math.max(0, Math.min(1, amount)));
}

/**
 * Sparkle-parity RGB shimmer: renders `label` with a 4-cell band of light sweeping across it.
 * Driven by a monotonic `frame` counter so animations stay smooth and deterministic in tests.
 */
export function shimmerText(
	label: string,
	frame: number,
	low: RgbColor = [120, 100, 190],
	high: RgbColor = [245, 235, 255],
): string {
	const chars = [...label];
	const cycle = chars.length + SHIMMER_BAND * 2;
	const position = (Math.abs(Math.floor(frame)) % cycle) - SHIMMER_BAND;
	let out = "";
	for (let i = 0; i < chars.length; i++) {
		const dist = Math.abs(i - position);
		const amount = Math.max(0, Math.min(1, 1 - dist / SHIMMER_BAND));
		const r = mixChannel(low[0], high[0], amount);
		const g = mixChannel(low[1], high[1], amount);
		const b = mixChannel(low[2], high[2], amount);
		out += `\x1b[1;38;2;${r};${g};${b}m${chars[i]}`;
	}
	return `${out}\x1b[0m`;
}

/**
 * Sparkle-parity transient error classification: retries network/timeout errors and
 * HTTP 408/425/429/5xx, while failing fast on 400/401/403/404/422 client errors.
 */
export function isTransientLlmError(message: string): boolean {
	if (!message) return false;
	const lower = message.toLowerCase();
	if (/\b(400|401|403|404|422)\b/.test(lower) && !/\b(408|425|429|5\d\d)\b/.test(lower)) {
		return false;
	}
	if (/\b(408|425|429|500|502|503|504|520|521|522|523|524|529)\b/.test(lower)) {
		return true;
	}
	return /(econnrefused|econnreset|etimedout|ehostunreach|enetunreach|enotfound|fetch failed|network|socket|timed out|timeout|rate limit|too many requests|overloaded|service unavailable|bad gateway|gateway timeout)/i.test(
		lower,
	);
}

/**
 * Sparkle-parity exponential backoff with up to 25% jitter, capped at 30s.
 */
export function computeBackoffMs(baseMs: number, attempt: number, maxBackoffMs = MAX_BACKOFF_MS, jitterFactor?: number): number {
	const exp = Math.min(baseMs * 2 ** Math.min(Math.max(0, attempt - 1), 16), maxBackoffMs);
	const jitter = exp * (jitterFactor !== undefined ? Math.max(0, Math.min(0.25, jitterFactor)) : Math.random() * 0.25);
	return Math.round(exp + jitter);
}

/**
 * Sparkle-grade live chat turn state: animated shimmer & prefill spinner, retry backoff countdown,
 * live thinking block, inline tool call pills, and token-by-token streaming Markdown with tok/s telemetry.
 */
export class ChatStreamState {
	public phase: ChatPhase = "idle";
	public modelId = "";
	public startedAt = 0;
	public firstTokenAt = 0;
	public thinkingStartedAt = 0;
	public thinkingEndedAt = 0;
	public thinkingText = "";
	public thinkingTokens = 0;
	public responseText = "";
	public responseTokens = 0;
	public tools: InlineToolEvent[] = [];
	public cards: AgentCardPayload[] = [];
	public frame = 0;
	public spinnerTick = 0;
	public animations = true;
	public showFullThinking = false;
	public aborted = false;
	public retrying: RetryState | null = null;
	public promptProgress: PromptProgressInfo | null = null;
	public errorMessage: string | null = null;

	start(modelId: string): void {
		this.phase = "prefill";
		this.modelId = modelId;
		this.startedAt = Date.now();
		this.firstTokenAt = 0;
		this.thinkingStartedAt = 0;
		this.thinkingEndedAt = 0;
		this.thinkingText = "";
		this.thinkingTokens = 0;
		this.responseText = "";
		this.responseTokens = 0;
		this.tools = [];
		this.cards = [];
		this.frame = 0;
		this.spinnerTick = 0;
		this.aborted = false;
		this.retrying = null;
		this.promptProgress = null;
		this.errorMessage = null;
	}

	tick(): void {
		this.frame++;
		this.spinnerTick = this.frame % SPINNER_FRAMES.length;
	}

	onPromptProgress(progress: PromptProgressInfo): void {
		if (progress.total <= 0) return;
		this.retrying = null;
		if (this.phase === "prefill" || this.phase === "retrying") {
			this.phase = "prefill";
			this.promptProgress = progress;
		}
	}

	onRetrying(state: RetryState): void {
		this.phase = "retrying";
		this.promptProgress = null;
		this.retrying = state;
	}

	clearRetrying(): void {
		this.retrying = null;
		if (this.phase === "retrying") {
			this.phase = "prefill";
		}
	}

	onThinkingDelta(delta: string): void {
		const now = Date.now();
		this.retrying = null;
		this.promptProgress = null;
		if (!this.firstTokenAt) this.firstTokenAt = now;
		if (!this.thinkingStartedAt) this.thinkingStartedAt = now;
		this.phase = "thinking";
		this.thinkingText += delta;
		this.thinkingTokens += Math.max(1, Math.ceil(delta.length / 4));
	}

	onTextDelta(delta: string): void {
		const now = Date.now();
		this.retrying = null;
		this.promptProgress = null;
		if (!this.firstTokenAt) this.firstTokenAt = now;
		if (this.thinkingStartedAt && !this.thinkingEndedAt) this.thinkingEndedAt = now;
		this.phase = "streaming";
		this.responseText += delta;
		this.responseTokens += Math.max(1, Math.ceil(delta.length / 4));
	}

	onToolStart(name: string, args: unknown): void {
		const now = Date.now();
		this.retrying = null;
		this.promptProgress = null;
		if (this.thinkingStartedAt && !this.thinkingEndedAt) this.thinkingEndedAt = now;
		this.phase = "tool";
		const preview = typeof args === "string" ? args : JSON.stringify(args ?? {});
		this.tools.push({
			name,
			argsPreview: preview.length > 60 ? `${preview.slice(0, 57)}…` : preview,
			status: "running",
			startedAt: now,
			durationMs: null,
		});
	}

	onToolEnd(name: string, isError: boolean): void {
		const now = Date.now();
		const target = [...this.tools].reverse().find((t) => t.name === name && t.status === "running");
		if (target) {
			target.status = isError ? "error" : "done";
			target.durationMs = now - target.startedAt;
		}
		this.phase = "prefill";
	}

	onCardRendered(card: AgentCardPayload): void {
		this.cards.push(card);
	}

	private elapsedSec(from = this.startedAt): string {
		if (!from) return "0.0s";
		return `${((Date.now() - from) / 1000).toFixed(1)}s`;
	}

	private tokensPerSec(): number {
		const total = this.thinkingTokens + this.responseTokens;
		if (total === 0 || !this.firstTokenAt) return 0;
		const sec = Math.max(0.2, (Date.now() - this.firstTokenAt) / 1000);
		return Math.round((total / sec) * 10) / 10;
	}

	private styledActivityLabel(label: string, low: RgbColor, high: RgbColor): string {
		return this.animations ? shimmerText(label, this.frame, low, high) : theme.bold(label);
	}

	/**
	 * Renders the live in-progress turn (shimmer status, retry countdown, thinking, tool pills, streaming Markdown + cursor).
	 */
	renderLive(width: number): string[] {
		if (this.phase === "idle") return [];
		const w = Math.max(24, width);
		const spin = spinnerFrame(this.frame);
		const lines: string[] = [];
		const tps = this.tokensPerSec();
		const totalTok = this.thinkingTokens + this.responseTokens;

		// 1. Animated shimmer status header (sparkle view.rs activity_line parity)
		if (this.phase === "retrying" && this.retrying) {
			const remainSec = Math.max(1, Math.ceil((this.retrying.retryAtMs - Date.now()) / 1000));
			const label = `Retrying in ${remainSec}s (${this.retrying.attempt}/${this.retrying.max})`;
			const reason = this.retrying.reason.length > 56 ? `${this.retrying.reason.slice(0, 53)}…` : this.retrying.reason;
			lines.push(
				`${theme.amberBold(spin)} ${this.styledActivityLabel(label, [180, 120, 40], [255, 220, 140])} ${theme.muted(`${reason} · esc to stop`)}`,
			);
		} else if (this.phase === "prefill") {
			if (this.promptProgress && this.promptProgress.total > 0) {
				const pp = this.promptProgress;
				const label = formatPromptProgressLabel(pp);
				const barW = 16;
				const filled = Math.min(barW, Math.round((Math.min(pp.processed, pp.total) / pp.total) * barW));
				const bar = `${theme.amber("━".repeat(filled))}${theme.subtle("─".repeat(barW - filled))}`;
				const prefillTps =
					pp.timeMs > 50 && pp.processed > pp.cache
						? ` · ${Math.round(((pp.processed - pp.cache) / (pp.timeMs / 1000)))} tok/s`
						: "";
				lines.push(
					`${theme.amberBold(spin)} ${this.styledActivityLabel(label, [170, 120, 50], [255, 225, 160])} ${theme.muted(`${this.elapsedSec()}${prefillTps} · esc to stop`)}`,
				);
				lines.push(`  ${bar} ${theme.subtle(this.modelId)}`);
			} else {
				lines.push(
					`${theme.amberBold(spin)} ${this.styledActivityLabel("Connecting…", [170, 120, 50], [255, 225, 160])} ${theme.muted(`${this.elapsedSec()} · ${this.modelId} · esc to stop`)}`,
				);
			}
		} else if (this.phase === "thinking") {
			lines.push(
				`${theme.violet(spin)} ${this.styledActivityLabel("Thinking…", [120, 90, 200], [235, 220, 255])} ${theme.muted(`${this.elapsedSec(this.thinkingStartedAt)} · ~${this.thinkingTokens} tok · ${tps} tok/s · esc to stop`)}`,
			);
		} else if (this.phase === "tool") {
			lines.push(
				`${theme.cyanBold(spin)} ${this.styledActivityLabel("Running tool…", [40, 150, 180], [180, 245, 255])} ${theme.muted(`${this.elapsedSec()} · esc to stop`)}`,
			);
		} else if (this.phase === "streaming") {
			lines.push(
				`${theme.emerald(spin)} ${this.styledActivityLabel("◆ tengu", [50, 175, 120], [195, 255, 225])} ${theme.muted(`${this.elapsedSec()} · ${totalTok} tok · ${tps} tok/s · esc to stop`)}`,
			);
		}

		// 2. Thinking block (live excerpt while thinking, or collapsed summary once done)
		if (this.thinkingText.length > 0) {
			if (this.phase === "thinking" || this.showFullThinking) {
				const wrappedThink = wrapTextWithAnsi(this.thinkingText.trim(), Math.max(16, w - 4));
				const slice = this.showFullThinking ? wrappedThink : wrappedThink.slice(-6);
				for (const l of slice) {
					lines.push(`${theme.violet("│")} ${theme.italic(theme.muted(l))}`);
				}
			} else {
				const thinkSec = this.thinkingStartedAt
					? (((this.thinkingEndedAt || Date.now()) - this.thinkingStartedAt) / 1000).toFixed(1)
					: "0.0";
				lines.push(theme.subtle(`  ▸ 💭 Thought for ${thinkSec}s (${this.thinkingTokens} tok) — Ctrl+T to toggle`));
			}
		}

		// 3. Inline tool call pills
		for (const t of this.tools) {
			if (t.status === "running") {
				lines.push(`  ${theme.cyanBold(spin)} ${theme.cyan(`⚙ ${t.name}`)} ${theme.subtle(t.argsPreview)} ${theme.muted(`(${this.elapsedSec(t.startedAt)})`)}`);
			} else if (t.status === "done") {
				lines.push(`  ${theme.emerald("✓")} ${theme.cyan(`⚙ ${t.name}`)} ${theme.subtle(`${t.durationMs ?? 0}ms`)}`);
			} else {
				lines.push(`  ${theme.crimson("✗")} ${theme.crimson(`⚙ ${t.name}`)} ${theme.subtle(`error · ${t.durationMs ?? 0}ms`)}`);
			}
		}

		// 3b. Agent-rendered UI cards
		for (const card of this.cards) {
			lines.push(...renderAgentCard(card, w));
		}

		// 4. Live streaming Markdown with block cursor
		if (this.responseText.length > 0) {
			const rendered = renderMarkdown(`${this.responseText}▍`, w);
			lines.push(...rendered);
		}

		return lines;
	}

	/**
	 * Produces the final committed transcript lines once the turn completes, fails, or is aborted.
	 */
	finalize(width: number): string[] {
		const w = Math.max(24, width);
		const lines: string[] = [];
		const totalTok = this.thinkingTokens + this.responseTokens;
		const tps = this.tokensPerSec();
		const dur = this.elapsedSec();

		lines.push(
			`${theme.violet("◆ tengu")} ${theme.subtle(`· ${this.modelId} · ${dur}${totalTok > 0 ? ` · ${totalTok} tok · ${tps} tok/s` : ""}${this.aborted ? " · Stopped" : ""}`)}`,
		);

		if (this.thinkingText.length > 0) {
			const thinkSec = this.thinkingStartedAt
				? (((this.thinkingEndedAt || Date.now()) - this.thinkingStartedAt) / 1000).toFixed(1)
				: "0.0";
			const chev = this.showFullThinking ? "▾" : "▸";
			lines.push(theme.subtle(`  ${chev} 💭 Thought for ${thinkSec}s (${this.thinkingTokens} tok)`));
			if (this.showFullThinking) {
				for (const l of wrapTextWithAnsi(this.thinkingText.trim(), Math.max(16, w - 4))) {
					lines.push(`${theme.violet("│")} ${theme.italic(theme.muted(l))}`);
				}
			}
		}

		for (const t of this.tools) {
			const icon = t.status === "error" ? theme.crimson("✗") : theme.emerald("✓");
			lines.push(`  ${icon} ${theme.cyan(`⚙ ${t.name}`)} ${theme.subtle(`${t.durationMs ?? 0}ms`)}`);
		}

		for (const card of this.cards) {
			lines.push(...renderAgentCard(card, w));
		}

		if (this.responseText.trim().length > 0) {
			lines.push(...renderMarkdown(this.responseText, w));
		} else if (this.aborted) {
			lines.push(theme.amber("  ⏹ Stopped"));
		}

		if (this.errorMessage && !this.aborted) {
			lines.push(theme.crimson(`  ✗ ${this.errorMessage}`));
			lines.push(theme.muted("    /retry to try again"));
		}

		lines.push("");
		this.phase = "idle";
		this.retrying = null;
		return lines;
	}
}
