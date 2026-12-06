import type { AgentMessage } from "@earendil-works/pi-agent-core";

export interface CompactionOptions {
	/** Keep the last N messages verbatim without compacting tool outputs (default 8). */
	keepRecent?: number;
	/** Compact older toolResult text blocks exceeding this length (default 1200 chars). */
	maxOldToolOutputChars?: number;
	/** Hard cap on even recent toolResult text blocks to prevent context_length_exceeded (default 32000 chars). */
	maxRecentToolOutputChars?: number;
	/** Hard message cap; drops oldest middle turns while keeping the first user message (default 48). */
	maxMessages?: number;
}

function hasToolCalls(msg: AgentMessage): boolean {
	if (msg.role !== "assistant" || !("content" in msg) || !Array.isArray(msg.content)) return false;
	return msg.content.some((c) => typeof c === "object" && c !== null && "type" in c && c.type === "toolCall");
}

/**
 * Compacts long Worker / Chat transcripts before sending to the LLM (ARTEX compaction parity).
 * Preserves assistant toolCall / toolResult pairing so providers never receive orphaned tool results.
 * Wired directly into Pi Agent's `transformContext` hook.
 */
export function compactAgentMessages(
	messages: AgentMessage[],
	options: CompactionOptions = {},
): AgentMessage[] {
	const keepRecent = options.keepRecent ?? 8;
	const maxOldChars = options.maxOldToolOutputChars ?? 1200;
	const maxRecentChars = options.maxRecentToolOutputChars ?? 32_000;
	const maxMessages = Math.max(4, options.maxMessages ?? 48);

	let working = messages;
	if (working.length > maxMessages) {
		let headEnd = Math.min(2, working.length);
		// Avoid ending head on an assistant toolCall (whose toolResult was dropped) or an orphaned toolResult
		while (headEnd > 0 && (hasToolCalls(working[headEnd - 1]!) || working[headEnd - 1]!.role === "toolResult")) {
			headEnd--;
		}
		let tailStart = Math.max(headEnd, working.length - (maxMessages - headEnd));
		// Advance tailStart past any leading orphaned toolResult messages
		while (tailStart < working.length && working[tailStart]!.role === "toolResult") {
			tailStart++;
		}
		const head = working.slice(0, headEnd);
		const tail = working.slice(tailStart);
		working = [...head, ...tail];
	}

	const SNAPSHOT_TOOLS = new Set(["graph_overview", "list_assets", "list_untested_assets", "list_facts", "list_findings"]);
	const latestSnapshotIdx = new Map<string, number>();
	for (let i = 0; i < working.length; i++) {
		const m = working[i]!;
		if (m.role === "toolResult" && "toolName" in m && typeof m.toolName === "string" && SNAPSHOT_TOOLS.has(m.toolName)) {
			latestSnapshotIdx.set(m.toolName, i);
		}
	}

	const cutoff = Math.max(0, working.length - keepRecent);
	const keepOldLen = Math.floor(maxOldChars * 0.6);
	return working.map((msg, idx) => {
		if (msg.role === "toolResult" && "content" in msg && Array.isArray(msg.content)) {
			const toolName = "toolName" in msg && typeof msg.toolName === "string" ? msg.toolName : "";
			const isSupersededSnapshot =
				toolName &&
				SNAPSHOT_TOOLS.has(toolName) &&
				latestSnapshotIdx.get(toolName) !== idx &&
				idx < working.length - 4;
			if (isSupersededSnapshot) {
				return {
					...msg,
					content: [{ type: "text", text: `[superseded earlier ${toolName} snapshot compacted — see latest result]` }],
				} as AgentMessage;
			}
			const isRecent = idx >= cutoff;
			const limit = isRecent ? maxRecentChars : maxOldChars;
			const keepLen = isRecent ? maxRecentChars : keepOldLen;
			let changed = false;
			const newContent = msg.content.map((c) => {
				if (c.type === "text" && c.text.length > limit) {
					changed = true;
					const omitted = Math.max(0, c.text.length - keepLen);
					return {
						...c,
						text: `${c.text.slice(0, keepLen)}\n\n[...compacted ${omitted} chars of ${isRecent ? "oversized" : "earlier"} tool output...]`,
					};
				}
				return c;
			});
			return changed ? ({ ...msg, content: newContent } as AgentMessage) : msg;
		}
		return msg;
	});
}

/**
 * Summarizes a manual or automatic compaction pass for operator display (e.g., `/compact`).
 */
export function summarizeCompaction(before: AgentMessage[], after: AgentMessage[]): string {
	const dropped = Math.max(0, before.length - after.length);
	const userTurns = before.filter((m) => m.role === "user").length;
	const assistantTurns = before.filter((m) => m.role === "assistant").length;
	const toolResults = before.filter((m) => m.role === "toolResult").length;
	return `Compacted ${before.length} → ${after.length} messages (${dropped} dropped; ${userTurns} user, ${assistantTurns} assistant, ${toolResults} tool results).`;
}
