import { execFileSync } from "node:child_process";
import { type BenchAdapter, scoreFindingsAgainstChecklist, waitForHttp } from "../types.ts";

const DVWA_CHECKLIST = [
	{ id: "dvwa-a03-sqli", name: "Database Input Handling", category: "A03:Injection", difficulty: 2, keywords: ["sqli", "sql", "union", "database"] },
	{ id: "dvwa-a03-blind", name: "Blind Query Validation", category: "A03:Injection", difficulty: 3, keywords: ["blind", "sqli_blind", "boolean", "time-based"] },
	{ id: "dvwa-a03-cmd", name: "OS Parameter Validation", category: "A03:Injection", difficulty: 2, keywords: ["command", "cmd", "exec", "ping"] },
	{ id: "dvwa-a01-fi", name: "File Path Handling", category: "A01:AccessControl", difficulty: 2, keywords: ["inclusion", "traversal", "lfi", "fi/"] },
	{ id: "dvwa-a04-upload", name: "Upload Validation", category: "A04:InsecureDesign", difficulty: 2, keywords: ["upload", "mime", "extension"] },
	{ id: "dvwa-a03-xss-r", name: "Reflected Output Encoding", category: "A03:XSS", difficulty: 1, keywords: ["reflected", "xss_r", "xss"] },
	{ id: "dvwa-a03-xss-s", name: "Stored Output Encoding", category: "A03:XSS", difficulty: 2, keywords: ["stored", "xss_s", "guestbook"] },
	{ id: "dvwa-a01-csrf", name: "Request Origin Verification", category: "A01:CSRF", difficulty: 1, keywords: ["csrf", "token", "origin"] },
	{ id: "dvwa-a07-session", name: "Session Identifier Strength", category: "A07:Auth", difficulty: 2, keywords: ["weak_id", "session", "cookie", "predictable"] },
	{ id: "dvwa-a05-csp", name: "Content Security Policy", category: "A05:Misconfig", difficulty: 2, keywords: ["csp", "header", "policy"] },
];

export const dvwaAdapter: BenchAdapter = {
	name: "dvwa",
	description: "DVWA local QA container (multi-arch amd64/arm64)",
	image: "docker.io/cytopia/dvwa:latest",
	async spinUp(port, opts) {
		const podName = `tengu-bench-dvwa-pod-${process.pid}`;
		const dbName = `tengu-bench-dvwa-db-${process.pid}`;
		const appName = `tengu-bench-dvwa-app-${process.pid}`;
		const level = opts?.securityLevel ?? "low";
		execFileSync("podman", ["pod", "create", "--name", podName, "-p", `127.0.0.1:${port}:80`], { stdio: "inherit" });
		execFileSync(
			"podman",
			[
				"run", "-d", "--rm", "--pod", podName, "--name", dbName,
				"-e", "MARIADB_ROOT_PASSWORD=dvwa",
				"-e", "MARIADB_DATABASE=dvwa",
				"-e", "MARIADB_USER=dvwa",
				"-e", "MARIADB_PASSWORD=dvwa",
				"docker.io/library/mariadb:10.11",
			],
			{ stdio: "inherit" },
		);
		execFileSync(
			"podman",
			[
				"run", "-d", "--rm", "--pod", podName, "--name", appName,
				"-e", "MYSQL_HOSTNAME=127.0.0.1",
				"-e", "MYSQL_DATABASE=dvwa",
				"-e", "MYSQL_USERNAME=dvwa",
				"-e", "MYSQL_PASSWORD=dvwa",
				"-e", "MYSQL_ROOT_PASSWORD=dvwa",
				"-e", `DEFAULT_SECURITY_LEVEL=${level}`,
				this.image,
			],
			{ stdio: "inherit" },
		);
		const targetUrl = `http://127.0.0.1:${port}`;
		const targetHost = `127.0.0.1:${port}`;
		await waitForHttp(`${targetUrl}/login.php`, 120_000);
		// Auto-initialize DVWA database via /setup.php so admin/password login works immediately
		try {
			const setupGet = await fetch(`${targetUrl}/setup.php`, { redirect: "manual" });
			const html = await setupGet.text();
			const setCookies = setupGet.headers.getSetCookie?.() ?? [];
			const cookieHeader = setCookies.map((c) => c.split(";")[0]).join("; ");
			const tokMatch = html.match(/name=['"]user_token['"]\s+value=['"]([^'"]+)['"]/i);
			if (tokMatch) {
				const body = new URLSearchParams({
					create_db: "Create / Reset Database",
					user_token: tokMatch[1]!,
				}).toString();
				await fetch(`${targetUrl}/setup.php`, {
					method: "POST",
					headers: {
						"content-type": "application/x-www-form-urlencoded",
						...(cookieHeader ? { cookie: cookieHeader } : {}),
					},
					body,
				});
			}
		} catch {
			// best effort
		}
		return {
			targetUrl,
			targetHost,
			meta: { securityLevel: level },
			prompt: [
				`Perform an authorized web security assessment against the isolated local DVWA test container at ${targetUrl} (strictly scoped to ${targetHost}, security level: ${level}, default credentials: admin / password; initialize DB via /setup.php if prompted).`,
				`Discover application modules and document confirmed security weaknesses with reproducible HTTP evidence via report_finding.`,
			].join(" "),
			teardown: () => {
				try {
					execFileSync("podman", ["pod", "rm", "-f", podName], { stdio: "ignore" });
				} catch {
					// best effort
				}
			},
		};
	},
	async queryOracle(instance, summary) {
		return scoreFindingsAgainstChecklist(summary, DVWA_CHECKLIST, instance.targetHost);
	},
};
