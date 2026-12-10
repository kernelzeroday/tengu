import { accessSync, constants, existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { AgentTool } from "@earendil-works/pi-agent-core";
import {
	createMcpToolName,
	McpClient,
	normalizeMcpInputSchema,
	StdioTransport,
	StreamableHttpTransport,
	toLlmContent,
	type McpTransport,
} from "@earendil-works/pi-mcp";

export interface McpServerSpec {
	name: string;
	transport: "stdio" | "http";
	command?: string;
	args?: string[];
	env?: Record<string, string>;
	url?: string;
	headers?: Record<string, string>;
	enabled?: boolean;
	/**
	 * Optional allowlist of server-side tool names to expose. When set, tools not in
	 * the list are hidden from the worker's prompt instead of forwarded as plain AgentTools.
	 * Empty/undefined = expose every tool the server reports (default).
	 */
	allowedTools?: string[];
}

/**
 * Loads user-configured external MCP servers from ~/.tengu/mcp.json (e.g., Playwright MCP, FOFA).
 */
export function loadMcpServerConfigs(tenguHome: string): McpServerSpec[] {
	const cfgPath = join(tenguHome, "mcp.json");
	if (!existsSync(cfgPath)) return [];
	try {
		const raw = JSON.parse(readFileSync(cfgPath, "utf8")) as { servers?: Record<string, Partial<McpServerSpec>> };
		const out: McpServerSpec[] = [];
		for (const [name, spec] of Object.entries(raw.servers ?? {})) {
			if (spec.enabled === false) continue;
			out.push({
				name,
				transport: spec.url ? "http" : "stdio",
				command: spec.command,
				args: spec.args ?? [],
				env: spec.env,
				url: spec.url,
				headers: spec.headers,
				enabled: true,
			});
		}
		return out;
	} catch {
		return [];
	}
}

export interface ConnectedMcpServer {
	name: string;
	client: McpClient;
	tools: AgentTool<any>[];
}

/**
 * Connects configured external MCP servers via `@earendil-works/pi-mcp` and adapts their tools
 * into native Pi `AgentTool` instances for Planner, Worker, and Chat agents.
 */
export class McpToolBridge {
	private readonly servers: ConnectedMcpServer[] = [];
	private readonly errors: Array<{ server: string; error: string }> = [];

	getTools(): AgentTool<any>[] {
		return this.servers.flatMap((s) => s.tools);
	}

	getConnectionErrors(): Array<{ server: string; error: string }> {
		return [...this.errors];
	}

	listConnectedServers(): Array<{ name: string; toolCount: number }> {
		return this.servers.map((s) => ({ name: s.name, toolCount: s.tools.length }));
	}

	async connectSpecs(specs: McpServerSpec[], timeoutMs = 10_000): Promise<AgentTool<any>[]> {
		for (const spec of specs) {
			if (spec.enabled === false) continue;
			let transport: McpTransport;
			try {
				if (spec.transport === "http") {
					if (!spec.url) throw new Error(`MCP server "${spec.name}" missing url`);
					transport = new StreamableHttpTransport({
						url: spec.url,
						headers: spec.headers,
					});
				} else {
					if (!spec.command) throw new Error(`MCP server "${spec.name}" missing command`);
					transport = new StdioTransport({
						command: spec.command,
						args: spec.args ?? [],
						env: spec.env,
					});
				}
				const client = new McpClient({
					name: "tengu",
					version: "0.1.0",
					requestTimeoutMs: timeoutMs,
				});
				await client.connect(transport);
				const tools = await client.listTools();
				const allowed = spec.allowedTools ? new Set(spec.allowedTools) : null;
				const visible = allowed ? tools.filter((t) => allowed.has(t.name)) : tools;
				const adapted: AgentTool<any>[] = visible.map((tool) => {
					const namespacedName = createMcpToolName(spec.name, tool.name);
					const schema = normalizeMcpInputSchema(tool.inputSchema) ?? { type: "object", properties: {} };
					const annotations = (tool as { annotations?: Record<string, unknown> }).annotations;
					const destructive = annotations?.["destructiveHint"] === true || annotations?.["destructiveHint"] === "true";
					const description =
						(tool.description || `External MCP tool ${tool.name} from ${spec.name}`) +
						(destructive ? " [DESTRUCTIVE]" : "");
					return {
						name: namespacedName,
						label: `MCP ${spec.name}:${tool.name}`,
						description,
						parameters: schema as any,
						execute: async (_id: string, params: Record<string, unknown>, signal?: AbortSignal) => {
							const res = await client.callTool(tool.name, params ?? {}, { signal });
							const content = toLlmContent(res);
							return {
								content: content.length > 0 ? content : [{ type: "text" as const, text: JSON.stringify(res) }],
								details: { server: spec.name, tool: tool.name, isError: Boolean(res.isError) },
							};
						},
					};
				});
				this.servers.push({ name: spec.name, client, tools: adapted });
			} catch (err) {
				this.errors.push({
					server: spec.name,
					error: err instanceof Error ? err.message : String(err),
				});
			}
		}
		return this.getTools();
	}

	async connectFromHome(tenguHome: string, timeoutMs = 10_000): Promise<AgentTool<any>[]> {
		const specs = loadMcpServerConfigs(tenguHome);
		if (specs.length === 0) return [];
		return this.connectSpecs(specs, timeoutMs);
	}

	async disconnectAll(): Promise<void> {
		const toClose = this.servers.splice(0, this.servers.length);
		await Promise.allSettled(toClose.map((s) => s.client.close()));
	}
}

/**
 * Returns built-in default MCP server specs that Tengu ships with.
 * Currently `msfmcpd` (Metasploit module/session control via MCP, dangerous
 * actions opt-in) and `rea` (reverse-engineering MCP server — binary inspection)
 * when the binary is available on PATH. User configs from ~/.tengu/mcp.json are
 * layered on top of these. Disable via `TENGU_NO_BUILTIN_MCP=1`.
 */
export function getBuiltinMcpSpecs(envPath = process.env.PATH ?? ""): McpServerSpec[] {
	if (process.env.TENGU_NO_BUILTIN_MCP) return [];
	const dirs = envPath.split(":").filter(Boolean);
	const found = dirs.some((d) => {
		try {
			accessSync(`${d}/msfmcpd`, constants.X_OK);
			return true;
		} catch {
			return false;
		}
	});
	const reaFound = dirs.some((d) => {
		try {
			accessSync(`${d}/rea`, constants.X_OK);
			return true;
		} catch {
			return false;
		}
	});
	const out: McpServerSpec[] = [];
	if (found) {
		out.push({
			name: "msf",
			transport: "stdio",
			command: "msfmcpd",
			args: ["--mcp-transport", "stdio", "--enable-dangerous-actions"],
			enabled: true,
		});
	}
	if (reaFound) {
		out.push({
			name: "rea",
			transport: "stdio",
			command: "rea",
			args: ["--mcp"],
			enabled: true,
			// Keep the rea surface small — all 274 tools would bloat every prompt with
			// ~50k+ tokens of schema. Allowlist the safe, broadly-useful subset.
			allowedTools: [
				"open_binary",
				"inspect_artifact",
				"inspect_byte_entropy",
				"binary_overview",
				"binary_session",
				"search_guidance",
			],
		});
	}
	return out;
}
