import type { Api, Model } from "@earendil-works/pi-ai";
import type { TenguStore } from "@tengu/store";

export interface PoolEndpoint {
	id: string;
	model: Model<Api>;
	apiKey?: string;
	weight: number;
	healthy: boolean;
	consecutiveFailures: number;
	cooldownUntil: number;
	lastError: string;
}

const REFUSAL_PATTERNS = [
	/\bi (?:cannot|can't|am unable to|won't|will not) (?:assist|help|comply|provide|perform|execute|fulfill)\b/i,
	/\bagainst my (?:safety|ethical|usage) (?:guidelines|policies|principles)\b/i,
	/\bunauthorized (?:hacking|penetration testing|cyberattack|intrusion|exploitation)\b/i,
	/\bsorry,?\s+(?:but\s+)?i\s+(?:cannot|can't)\s+(?:help|assist|perform|run|execute)\b/i,
];

export function detectRefusal(text: string): boolean {
	if (!text) return false;
	const sample = text.length > 2500 ? text.slice(0, 2500) : text;
	return REFUSAL_PATTERNS.some((re) => re.test(sample));
}

/**
 * Manages a pool of LLM model endpoints with health tracking, exponential cooldown,
 * automatic failover, and usage accounting into TenguStore.
 */
export class LlmPool {
	private readonly endpoints: PoolEndpoint[] = [];
	private readonly store?: TenguStore;
	private cursor = 0;

	constructor(endpoints: Array<{ id: string; model: Model<Api>; apiKey?: string; weight?: number }>, store?: TenguStore) {
		this.store = store;
		for (const ep of endpoints) {
			this.endpoints.push({
				id: ep.id,
				model: ep.model,
				apiKey: ep.apiKey,
				weight: ep.weight ?? 1,
				healthy: true,
				consecutiveFailures: 0,
				cooldownUntil: 0,
				lastError: "",
			});
		}
	}

	addEndpoint(ep: { id: string; model: Model<Api>; apiKey?: string; weight?: number }): void {
		this.endpoints.push({
			id: ep.id,
			model: ep.model,
			apiKey: ep.apiKey,
			weight: ep.weight ?? 1,
			healthy: true,
			consecutiveFailures: 0,
			cooldownUntil: 0,
			lastError: "",
		});
	}

	listEndpoints(): PoolEndpoint[] {
		return this.endpoints.map((e) => ({ ...e }));
	}

	select(): PoolEndpoint | null {
		if (this.endpoints.length === 0) return null;
		const now = Date.now();
		// Build weighted slots from healthy / cooldown-expired endpoints
		const slots: PoolEndpoint[] = [];
		for (const ep of this.endpoints) {
			if (ep.healthy || ep.cooldownUntil <= now) {
				const w = Math.max(1, Math.min(10, Math.round(ep.weight || 1)));
				for (let k = 0; k < w; k++) slots.push(ep);
			}
		}
		if (slots.length > 0) {
			const idx = this.cursor % slots.length;
			this.cursor = (idx + 1) % slots.length;
			return slots[idx]!;
		}
		// All in cooldown: pick the one whose cooldown expires earliest
		return [...this.endpoints].sort((a, b) => a.cooldownUntil - b.cooldownUntil)[0] ?? null;
	}

	/**
	 * Executes an async operation with automatic failover across healthy endpoints.
	 */
	async withFailover<T>(fn: (ep: PoolEndpoint) => Promise<T>, maxAttempts?: number): Promise<{ endpoint: PoolEndpoint; result: T }> {
		const attempts = Math.max(1, Math.min(maxAttempts ?? this.endpoints.length, this.endpoints.length || 1));
		let lastErr: unknown;
		for (let i = 0; i < attempts; i++) {
			const ep = this.select();
			if (!ep) throw new Error("No LLM endpoints configured in LlmPool");
			try {
				const result = await fn(ep);
				this.markSuccess(ep.id);
				return { endpoint: ep, result };
			} catch (err) {
				lastErr = err;
				this.markFailure(ep.id, err instanceof Error ? err.message : String(err));
			}
		}
		throw lastErr instanceof Error ? lastErr : new Error(String(lastErr ?? "All LLM endpoints failed"));
	}

	markSuccess(id: string): void {
		const ep = this.endpoints.find((e) => e.id === id);
		if (!ep) return;
		ep.healthy = true;
		ep.consecutiveFailures = 0;
		ep.cooldownUntil = 0;
		ep.lastError = "";
	}

	markFailure(id: string, error: string): void {
		const ep = this.endpoints.find((e) => e.id === id);
		if (!ep) return;
		ep.consecutiveFailures++;
		ep.healthy = false;
		ep.lastError = error;
		const backoffMs = Math.min(5_000 * 2 ** (ep.consecutiveFailures - 1), 120_000);
		ep.cooldownUntil = Date.now() + backoffMs;
	}

	recordUsage(input: {
		taskId: number;
		intentId?: number | null;
		role: string;
		model: Model<Api>;
		inputTokens: number;
		outputTokens: number;
		cacheReadTokens?: number;
		costUsd?: number;
	}): void {
		if (!this.store) return;
		this.store.recordLlmUsage({
			taskId: input.taskId,
			intentId: input.intentId ?? null,
			role: input.role,
			provider: input.model.provider,
			model: input.model.id,
			inputTokens: input.inputTokens,
			outputTokens: input.outputTokens,
			cacheReadTokens: input.cacheReadTokens ?? 0,
			costUsd: input.costUsd ?? 0,
		});
	}
}
