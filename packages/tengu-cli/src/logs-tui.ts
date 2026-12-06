import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { visibleWidth } from "@earendil-works/pi-tui";

export interface DiscoveredLog {
	path: string;
	label: string;
	mtimeMs: number;
	sizeBytes: number;
	isLive: boolean;
}

const LIVE_THRESHOLD_MS = 60_000;

const ANSI = {
	reset: "\x1b[0m",
	bold: "\x1b[1m",
	dim: "\x1b[2m",
	red: "\x1b[31m",
	green: "\x1b[32m",
	yellow: "\x1b[33m",
	blue: "\x1b[34m",
	magenta: "\x1b[35m",
	cyan: "\x1b[36m",
	white: "\x1b[37m",
	bgSel: "\x1b[48;5;238m",
	bgBar: "\x1b[48;5;235m",
	brightRed: "\x1b[91m",
	brightGreen: "\x1b[92m",
	brightYellow: "\x1b[93m",
	brightCyan: "\x1b[96m",
};

function scanForLogs(rootDir: string, maxDepth: number, out: string[], depth = 0): void {
	if (depth > maxDepth || !existsSync(rootDir)) return;
	let entries;
	try {
		entries = readdirSync(rootDir, { withFileTypes: true });
	} catch {
		return;
	}
	for (const ent of entries) {
		const full = join(rootDir, ent.name);
		if (ent.isFile() && (ent.name === "tengu.log" || ent.name.endsWith(".tengu.log"))) {
			out.push(full);
		} else if (ent.isDirectory() && depth < maxDepth) {
			if (depth === 0 && rootDir === "/tmp") {
				if (!/^(bench|juicebench|tengu|autoresearch)/i.test(ent.name)) continue;
				if (/^tengu-.*-home-/i.test(ent.name)) continue;
			}
			scanForLogs(full, maxDepth, out, depth + 1);
		}
	}
}

function makeLabel(filePath: string, tenguHome: string): string {
	if (filePath === join(tenguHome, "tengu.log")) return "~/.tengu/tengu.log";
	const runsDir = join(tenguHome, "runs");
	if (filePath.startsWith(runsDir + "/")) {
		return filePath.slice(runsDir.length + 1).replace(/\.tengu\.log$/, "");
	}
	if (filePath.startsWith("/tmp/")) {
		return filePath.slice(5).replace(/\/tengu\.log$/, "");
	}
	const parent = basename(dirname(filePath));
	const file = basename(filePath);
	return parent && parent !== "." ? `${parent}/${file}` : file;
}

export function discoverLogFiles(tenguHome: string, extraPath?: string): DiscoveredLog[] {
	const rawPaths = new Set<string>();
	const mainLog = join(tenguHome, "tengu.log");
	if (existsSync(mainLog)) rawPaths.add(mainLog);

	const found: string[] = [];
	scanForLogs(join(tenguHome, "runs"), 3, found);
	scanForLogs("/tmp", 3, found);
	for (const p of found) rawPaths.add(p);

	if (extraPath) {
		const abs = resolve(extraPath);
		if (existsSync(abs)) rawPaths.add(abs);
	}

	const now = Date.now();
	const items: DiscoveredLog[] = [];
	for (const p of rawPaths) {
		try {
			const st = statSync(p);
			if (!st.isFile()) continue;
			items.push({
				path: p,
				label: makeLabel(p, tenguHome),
				mtimeMs: st.mtimeMs,
				sizeBytes: st.size,
				isLive: now - st.mtimeMs <= LIVE_THRESHOLD_MS,
			});
		} catch {
			// skip disappeared files
		}
	}
	items.sort((a, b) => {
		if (a.isLive !== b.isLive) return a.isLive ? -1 : 1;
		return b.mtimeMs - a.mtimeMs;
	});
	return items;
}

function formatAge(mtimeMs: number): string {
	const sec = Math.max(0, Math.floor((Date.now() - mtimeMs) / 1000));
	if (sec < 60) return `${sec}s`;
	if (sec < 3600) return `${Math.floor(sec / 60)}m`;
	if (sec < 86400) return `${Math.floor(sec / 3600)}h`;
	return `${Math.floor(sec / 86400)}d`;
}

function formatBytes(bytes: number): string {
	if (bytes < 1024) return `${bytes}B`;
	if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)}K`;
	return `${(bytes / (1024 * 1024)).toFixed(1)}M`;
}

function truncateAnsiSafe(plain: string, maxCols: number): string {
	if (maxCols <= 0) return "";
	if (visibleWidth(plain) <= maxCols) return plain;
	let out = "";
	let w = 0;
	for (const ch of plain) {
		const cw = visibleWidth(ch);
		if (w + cw > maxCols - 1) break;
		out += ch;
		w += cw;
	}
	return `${out}…`;
}

/**
 * Wrap a raw log line into display rows of at most maxCols visible columns.
 * Prefers breaking at whitespace; hard-breaks otherwise. Empty source lines
 * render as a single blank row.
 */
function wrapLogLine(raw: string, maxCols: number): string[] {
	if (maxCols <= 0) return [""];
	const text = raw.replace(/\r/g, "").replace(/\t/g, "  ");
	if (!text) return [""];
	if (visibleWidth(text) <= maxCols) return [text];

	const lines: string[] = [];
	let remaining = text;
	let guard = 0;
	while (visibleWidth(remaining) > maxCols && guard++ < 512) {
		let used = 0;
		let hardEnd = 0; // index just past the last char that fits
		let lastSpaceEnd = -1; // index just past the last whitespace char that fits
		for (let i = 0; i < remaining.length; i++) {
			const ch = remaining[i]!;
			const cw = visibleWidth(ch);
			if (used + cw > maxCols) break;
			used += cw;
			hardEnd = i + 1;
			if (/\s/.test(ch)) lastSpaceEnd = i + 1;
		}
		// Prefer the last whitespace break that fits; fall back to a hard break.
		const breakAt = lastSpaceEnd > 0 && lastSpaceEnd <= hardEnd ? lastSpaceEnd : hardEnd;
		lines.push(remaining.slice(0, breakAt).trimEnd());
		remaining = remaining.slice(breakAt).trimStart();
	}
	if (remaining) lines.push(remaining);
	return lines;
}

function padRight(text: string, width: number): string {
	const w = visibleWidth(text);
	if (w >= width) return text;
	return text + " ".repeat(width - w);
}

/**
 * Returns the ANSI prefix/suffix pair for the class of the given line.
 * Pure classification — no clipping/padding, so it can be applied to every
 * wrapped row of a multi-line log line (otherwise only the first row keeps
 * the intended color).
 */
function colorizeClassForLine(text: string): { prefix: string; suffix: string } {
	if (/\[finding_reported\]|\bCRITICAL\b/i.test(text)) {
		return { prefix: `${ANSI.bold}${ANSI.brightRed}`, suffix: ANSI.reset };
	}
	if (/\bHIGH\b|error|failed|exception/i.test(text)) {
		return { prefix: ANSI.brightYellow, suffix: ANSI.reset };
	}
	if (/\[runtime_configured\]/i.test(text)) {
		return { prefix: `${ANSI.bold}${ANSI.brightGreen}`, suffix: ANSI.reset };
	}
	if (/\[planner_round\]|\[planner_statement\]|\[task_started\]|\[task_finished\]/i.test(text)) {
		return { prefix: `${ANSI.bold}${ANSI.brightCyan}`, suffix: ANSI.reset };
	}
	if (/\[worker_started\]|\[worker_finished\]/i.test(text)) {
		return { prefix: ANSI.cyan, suffix: ANSI.reset };
	}
	if (/\[tool_call\]/i.test(text)) {
		return { prefix: ANSI.magenta, suffix: ANSI.reset };
	}
	if (/^\[telemetry /i.test(text)) {
		return { prefix: ANSI.dim, suffix: ANSI.reset };
	}
	return { prefix: "", suffix: "" };
}

function colorizeLogLine(raw: string, maxCols: number): string {
	const clipped = truncateAnsiSafe(raw.replace(/\r/g, "").replace(/\t/g, "  "), maxCols);
	const { prefix, suffix } = colorizeClassForLine(clipped);
	return prefix + clipped + suffix;
}

export interface LogsTuiOptions {
	tenguHome: string;
	initialFile?: string;
}

export async function startTenguLogsTui(opts: LogsTuiOptions): Promise<void> {
	let logs = discoverLogFiles(opts.tenguHome, opts.initialFile);
	let selectedIdx = 0;
	if (opts.initialFile) {
		const abs = resolve(opts.initialFile);
		const foundIdx = logs.findIndex((l) => l.path === abs);
		if (foundIdx >= 0) selectedIdx = foundIdx;
	}

	let focus: "logs" | "sidebar" = "logs";
	let showSidebar = true;
	let follow = true;
	let hideTelemetry = false;
	let findingsOnly = false;
	let filterQuery = "";
	let searchMode = false;
	let searchDraft = "";
	let scrollTop = 0;
	let rawLines: string[] = [];
	let filteredLines: string[] = [];

	const reloadSelectedContent = () => {
		const current = logs[selectedIdx];
		if (!current || !existsSync(current.path)) {
			rawLines = ["(No log file selected or file does not exist yet)"];
		} else {
			try {
				const text = readFileSync(current.path, "utf8");
				rawLines = text.length > 0 ? text.split("\n") : ["(Empty log file)"];
				if (rawLines.length > 1 && rawLines[rawLines.length - 1] === "") rawLines.pop();
			} catch (err) {
				rawLines = [`(Failed to read ${current.path}: ${err instanceof Error ? err.message : String(err)})`];
			}
		}
		applyFilters();
	};

	const applyFilters = () => {
		const q = filterQuery.trim().toLowerCase();
		filteredLines = rawLines.filter((line) => {
			if (hideTelemetry && /^\[telemetry /i.test(line)) return false;
			if (findingsOnly && !/\[finding_reported\]|\b(CRITICAL|HIGH|MEDIUM|LOW)\b|Findings:/i.test(line)) return false;
			if (q && !line.toLowerCase().includes(q)) return false;
			return true;
		});
		if (filteredLines.length === 0) {
			filteredLines = ["(No lines match current filter)"];
		}
	};

	const refreshDiscovery = () => {
		const prevPath = logs[selectedIdx]?.path;
		logs = discoverLogFiles(opts.tenguHome, opts.initialFile);
		if (prevPath) {
			const idx = logs.findIndex((l) => l.path === prevPath);
			selectedIdx = idx >= 0 ? idx : Math.min(selectedIdx, Math.max(0, logs.length - 1));
		} else {
			selectedIdx = 0;
		}
		reloadSelectedContent();
	};

	reloadSelectedContent();

	return await new Promise<void>((resolvePromise) => {
		const stdin = process.stdin;
		const stdout = process.stdout;

		const render = () => {
			const cols = Math.max(40, stdout.columns || 120);
			const rows = Math.max(12, stdout.rows || 32);
			const sidebarW = showSidebar && cols >= 72 ? Math.min(34, Math.floor(cols * 0.3)) : 0;
			const mainW = sidebarW > 0 ? cols - sidebarW - 1 : cols;
			const bodyRows = rows - 2; // 1 header + 1 footer

			const displayRows = buildDisplayRows(mainW);
			const maxScroll = Math.max(0, displayRows.length - bodyRows);
			if (follow) {
				scrollTop = maxScroll;
			} else {
				scrollTop = Math.max(0, Math.min(scrollTop, maxScroll));
			}

			const current = logs[selectedIdx];
			const liveBadge = current?.isLive ? `${ANSI.brightGreen}● LIVE${ANSI.reset}` : `${ANSI.dim}○ OLD${ANSI.reset}`;
			const titleText = current ? `${current.label} (${formatBytes(current.sizeBytes)}, ${filteredLines.length} lines)` : "No runs found";
			const flagsText = [
				follow ? `${ANSI.brightGreen}FOLLOW${ANSI.reset}` : `${ANSI.yellow}PAUSED${ANSI.reset}`,
				hideTelemetry ? `${ANSI.cyan}NO-TELEM${ANSI.reset}` : "",
				findingsOnly ? `${ANSI.brightRed}FINDINGS${ANSI.reset}` : "",
				filterQuery ? `${ANSI.brightYellow}/${filterQuery}${ANSI.reset}` : "",
			]
				.filter(Boolean)
				.join(" ");

			const headerLeft = ` ${ANSI.bold}TENGU LOGS${ANSI.reset} ${liveBadge} ${truncateAnsiSafe(titleText, Math.max(10, cols - 48))}`;
			const headerLine = `${ANSI.bgBar}${padRight(`${headerLeft}  ${flagsText}`, cols)}${ANSI.reset}`;

			const outLines: string[] = [headerLine];
			for (let r = 0; r < bodyRows; r++) {
				let leftPart = "";
				if (sidebarW > 0) {
					if (r === 0) {
						const hdr = focus === "sidebar" ? `${ANSI.bold}${ANSI.brightCyan}RUNS (${logs.length}) [FOCUSED]${ANSI.reset}` : `${ANSI.dim}RUNS (${logs.length})${ANSI.reset}`;
						leftPart = padRight(truncateAnsiSafe(hdr, sidebarW), sidebarW);
					} else {
						const idx = r - 1;
						const item = logs[idx];
						if (item) {
							const dot = item.isLive ? `${ANSI.brightGreen}●${ANSI.reset}` : `${ANSI.dim}○${ANSI.reset}`;
							const age = formatAge(item.mtimeMs);
							const labelW = Math.max(6, sidebarW - age.length - 4);
							const lbl = truncateAnsiSafe(item.label, labelW);
							const rowTxt = ` ${dot} ${padRight(lbl, labelW)} ${ANSI.dim}${age}${ANSI.reset}`;
							if (idx === selectedIdx) {
								leftPart = `${ANSI.bgSel}${padRight(rowTxt, sidebarW)}${ANSI.reset}`;
							} else {
								leftPart = padRight(rowTxt, sidebarW);
							}
						} else {
							leftPart = " ".repeat(sidebarW);
						}
					}
				}
				const srcRow = displayRows[scrollTop + r];
				const rowText = srcRow ? srcRow.text : "";
				const rowRaw = srcRow ? srcRow.raw : "";
				const clippedRow = truncateAnsiSafe(rowText, mainW);
				const classFor = colorizeClassForLine(rowRaw);
				const rightPart = padRight(classFor.prefix + clippedRow + classFor.suffix, mainW);
				outLines.push(sidebarW > 0 ? `${leftPart}${ANSI.dim}│${ANSI.reset}${rightPart}` : rightPart);
			}

			let footerContent: string;
			if (searchMode) {
				footerContent = ` ${ANSI.bold}${ANSI.brightYellow}Filter /${searchDraft}█${ANSI.reset}  ${ANSI.dim}(Enter apply, Esc cancel)${ANSI.reset}`;
			} else {
				footerContent = ` ${ANSI.dim}Tab:focus  [/]:switch run  ↑↓/wheel:scroll  f:follow  t:telemetry  F:findings  /:filter  c:clear  b:sidebar  r:refresh  q:quit${ANSI.reset}`;
			}
			const footerLine = `${ANSI.bgBar}${padRight(truncateAnsiSafe(footerContent, cols), cols)}${ANSI.reset}`;
			outLines.push(footerLine);

			stdout.write(`\x1b[H${outLines.join("\r\n")}`);
		};

		const cleanup = () => {
			clearInterval(timer);
			stdout.off("resize", onResize);
			stdin.off("data", onData);
			if (stdin.isTTY) {
				try {
					stdin.setRawMode(false);
				} catch {
					// ignore
				}
			}
			// Stop the stdin stream staying in flowing mode after the data handler
			// is detached — otherwise the event loop keeps alive and the process
			// never fully exits after a clean `q`.
			try {
				stdin.pause();
			} catch {
				// ignore
			}
			stdout.write("\x1b[?1006l\x1b[?1000l\x1b[?25h\x1b[?1049l");
			resolvePromise();
		};

		const selectRun = (nextIdx: number) => {
			if (logs.length === 0) return;
			selectedIdx = (nextIdx + logs.length) % logs.length;
			follow = logs[selectedIdx]?.isLive ?? false;
			scrollTop = 0;
			reloadSelectedContent();
			render();
		};

		const computeMainW = (): number => {
			const cols = Math.max(40, stdout.columns || 120);
			const sidebarW = showSidebar && cols >= 72 ? Math.min(34, Math.floor(cols * 0.3)) : 0;
			return sidebarW > 0 ? cols - sidebarW - 1 : cols;
		};
		const buildDisplayRows = (mainW: number): Array<{ text: string; raw: string }> => {
			const rows: Array<{ text: string; raw: string }> = [];
			for (const line of filteredLines) {
				for (const row of wrapLogLine(line, mainW)) {
					rows.push({ text: row, raw: line });
				}
			}
			return rows;
		};
		const scrollBy = (delta: number) => {
			const rows = Math.max(12, stdout.rows || 32);
			const bodyRows = rows - 2;
			const maxScroll = Math.max(0, buildDisplayRows(computeMainW()).length - bodyRows);
			if (delta < 0) follow = false;
			scrollTop = Math.max(0, Math.min(maxScroll, scrollTop + delta));
			if (scrollTop >= maxScroll && delta > 0) follow = true;
			render();
		};

		const onResize = () => render();

		const onData = (buf: Buffer) => {
			const s = buf.toString("utf8");

			// SGR mouse wheel: \x1b[<64;x;yM (up) / \x1b[<65;x;yM (down)
			if (s.startsWith("\x1b[<")) {
				const m = s.match(/^\x1b\[<(\d+);(\d+);(\d+)([Mm])/);
				if (m) {
					const btn = Number(m[1]);
					if (btn === 64) scrollBy(-3);
					else if (btn === 65) scrollBy(3);
				}
				return;
			}

			if (searchMode) {
				if (s === "\r" || s === "\n") {
					filterQuery = searchDraft;
					searchMode = false;
					applyFilters();
					render();
				} else if (s === "\x1b" || s === "\x03") {
					searchMode = false;
					render();
				} else if (s === "\x7f" || s === "\b") {
					searchDraft = searchDraft.slice(0, -1);
					render();
				} else if (s.length === 1 && s >= " ") {
					searchDraft += s;
					render();
				}
				return;
			}

			if (s === "q" || s === "\x03") {
				cleanup();
				return;
			}
			if (s === "\t") {
				focus = focus === "logs" ? "sidebar" : "logs";
				render();
				return;
			}
			if (s === "b") {
				showSidebar = !showSidebar;
				if (!showSidebar) focus = "logs";
				render();
				return;
			}
			if (s === "[") {
				selectRun(selectedIdx - 1);
				return;
			}
			if (s === "]") {
				selectRun(selectedIdx + 1);
				return;
			}
			if (s === "f") {
				follow = !follow;
				render();
				return;
			}
			if (s === "t") {
				hideTelemetry = !hideTelemetry;
				applyFilters();
				render();
				return;
			}
			if (s === "F") {
				findingsOnly = !findingsOnly;
				applyFilters();
				render();
				return;
			}
			if (s === "/") {
				searchMode = true;
				searchDraft = filterQuery;
				render();
				return;
			}
			if (s === "c") {
				filterQuery = "";
				findingsOnly = false;
				hideTelemetry = false;
				applyFilters();
				render();
				return;
			}
			if (s === "r") {
				refreshDiscovery();
				render();
				return;
			}
			if (s === "g") {
				follow = false;
				scrollTop = 0;
				render();
				return;
			}
			if (s === "G") {
				follow = true;
				render();
				return;
			}

			const up = s === "\x1b[A" || s === "k";
			const down = s === "\x1b[B" || s === "j";
			const pgUp = s === "\x1b[5~";
			const pgDn = s === "\x1b[6~";

			if (focus === "sidebar") {
				if (up) selectRun(selectedIdx - 1);
				else if (down) selectRun(selectedIdx + 1);
				else if (s === "\r" || s === "\n") {
					focus = "logs";
					render();
				}
				return;
			}

			if (up) scrollBy(-1);
			else if (down) scrollBy(1);
			else if (pgUp) scrollBy(-Math.max(5, (stdout.rows || 32) - 4));
			else if (pgDn) scrollBy(Math.max(5, (stdout.rows || 32) - 4));
		};

		stdout.write("\x1b[?1049h\x1b[?25l\x1b[?1000h\x1b[?1006h\x1b[2J");
		if (stdin.isTTY) stdin.setRawMode(true);
		stdin.resume();
		stdin.on("data", onData);
		stdout.on("resize", onResize);

		const timer = setInterval(() => {
			refreshDiscovery();
			render();
		}, 750);

		render();
	});
}
