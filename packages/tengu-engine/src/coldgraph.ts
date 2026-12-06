import type { ExplorationNode } from "@tengu/store";

/**
 * 1:1 TypeScript adaptation of ARTEX/Pojun `agent/coldgraph.go` digest compaction.
 * Summarizes older facts and completed intents into compact `cold_digests` so the
 * Planner's pre-fetched Graph Overview stays bounded on long multi-round runs without
 * silently discarding earlier discoveries.
 */
export interface ColdDigestBlock {
	olderFactCount: number;
	olderDoneIntentCount: number;
	factHighlights: string[];
	completedIntentHighlights: string[];
}

export function buildColdDigest(
	allFacts: ExplorationNode[],
	allDoneIntents: ExplorationNode[],
	hotFactLimit = 12,
	hotIntentLimit = 8,
): ColdDigestBlock | null {
	const olderFacts = allFacts.slice(hotFactLimit);
	const olderIntents = allDoneIntents.slice(hotIntentLimit);
	if (olderFacts.length === 0 && olderIntents.length === 0) return null;

	const factHighlights = olderFacts
		.slice(0, 20)
		.map((f) => `#${f.id}: ${f.summary.replace(/\s+/g, " ").slice(0, 120)}`);

	const completedIntentHighlights = olderIntents
		.slice(0, 15)
		.map((i) => `#${i.id} [${i.state}]: ${i.summary.replace(/\s+/g, " ").slice(0, 100)}`);

	return {
		olderFactCount: olderFacts.length,
		olderDoneIntentCount: olderIntents.length,
		factHighlights,
		completedIntentHighlights,
	};
}
