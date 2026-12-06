import type { TenguStore } from "@tengu/store";

/**
 * 1:1 TypeScript port of ARTEX/Pojun `agent/hygiene.go` & `agent/pacing.go`.
 */

export interface StaleIntentItem {
	id: number;
	summary: string;
	ageMinutes: number;
	priority: number;
	warning: string;
}

export function findStaleOpenIntents(
	store: TenguStore,
	taskId: number,
	staleAfterMinutes = 15,
	maxOpenBacklog = 20,
): StaleIntentItem[] {
	const openIntents = store
		.listExplorationNodes({ taskId, kind: "intent", state: "open", limit: maxOpenBacklog })
		.nodes;
	const now = Date.now();
	const out: StaleIntentItem[] = [];
	for (const intent of openIntents) {
		const createdMs = Date.parse(intent.createdAt) || now;
		const ageMinutes = Math.round(((now - createdMs) / 60_000) * 10) / 10;
		const priority = Number((intent.payload as Record<string, unknown>)?.priority ?? 5);
		if (ageMinutes >= staleAfterMinutes) {
			out.push({
				id: intent.id,
				summary: intent.summary,
				ageMinutes,
				priority,
				warning: `Queued for ${ageMinutes} min without execution; verify premise is still valid or retire_intent.`,
			});
		}
	}
	return out;
}

export function renderBacklogHygiene(store: TenguStore, taskId: number, staleAfterMinutes = 15): string {
	const items = findStaleOpenIntents(store, taskId, staleAfterMinutes);
	if (items.length === 0) return "";
	const lines = [
		"## Backlog Hygiene (Review Queued Intents)",
		"The following open intents have been waiting in the queue. Decide for each: keep if still high-value, or call `retire_intent` with a concrete reason (or `superseded_by` if covered by another intent):",
	];
	for (const it of items.slice(0, 5)) {
		lines.push(`- Intent #${it.id} (age ${it.ageMinutes}m, priority ${it.priority}): ${it.summary.slice(0, 90)}`);
		lines.push(`  ! ${it.warning}`);
	}
	if (items.length > 5) {
		lines.push(`- ...and ${items.length - 5} more queued intents.`);
	}
	return lines.join("\n");
}

export function renderPacingGuidance(limit: number, workers: number, active: number): string {
	return [
		"## Dispatch Pacing",
		`- Active intents (open + running): ${active} / queue threshold ${limit} (workers: ${workers}).`,
		`- When workers are actively running or the queue has backlog, add at most 1–2 high-value intents; only dispatch 3–5 intents when the frontier is empty.`,
		`- If active intents reach ${limit}, additional \`add_intent\` calls are rejected until workers drain or stale intents are retired via \`retire_intent\`.`,
	].join("\n");
}
