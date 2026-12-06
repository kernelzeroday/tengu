import { createServer as createHttpServer, type Server as HttpServer } from "node:http";
import { createServer as createTcpServer, type Server as TcpServer, type Socket } from "node:net";

const MAX_CAPTURE_BYTES = 16_384;

export interface ListenerCallbackEvent {
	id: number;
	listenerId: string;
	protocol: "http" | "tcp";
	remoteAddress: string;
	method?: string;
	path?: string;
	headers?: Record<string, string>;
	payload: string;
	receivedAt: string;
}

export interface ListenerInfo {
	id: string;
	protocol: "http" | "tcp";
	host: string;
	port: number;
	startedAt: string;
	eventCount: number;
}

interface ActiveListener {
	info: ListenerInfo;
	server: HttpServer | TcpServer;
	sockets: Set<Socket>;
	events: ListenerCallbackEvent[];
}

export class ListenerManager {
	private readonly listeners = new Map<string, ActiveListener>();
	private seq = 0;

	async start(input: {
		id?: string;
		protocol?: "http" | "tcp";
		host?: string;
		port?: number;
	}): Promise<ListenerInfo> {
		const protocol = input.protocol ?? "http";
		const host = input.host ?? "127.0.0.1";
		const port = input.port ?? 0;
		const id = input.id ?? `lst-${++this.seq}`;
		if (this.listeners.has(id)) {
			throw new Error(`Listener "${id}" already exists`);
		}

		const events: ListenerCallbackEvent[] = [];
		const sockets = new Set<Socket>();
		let eventSeq = 0;

		if (protocol === "http") {
			const server = createHttpServer((req, res) => {
				const chunks: Buffer[] = [];
				let captured = 0;
				req.on("error", () => {
					if (!res.writableEnded) res.destroy();
				});
				req.on("data", (c: Buffer) => {
					if (captured >= MAX_CAPTURE_BYTES) return;
					const remaining = MAX_CAPTURE_BYTES - captured;
					chunks.push(c.length > remaining ? c.subarray(0, remaining) : c);
					captured += Math.min(c.length, remaining);
				});
				req.on("end", () => {
					const hdrs: Record<string, string> = {};
					for (const [k, v] of Object.entries(req.headers)) {
						if (v !== undefined) hdrs[k] = Array.isArray(v) ? v.join(", ") : v;
					}
					events.push({
						id: ++eventSeq,
						listenerId: id,
						protocol: "http",
						remoteAddress: req.socket.remoteAddress ?? "",
						method: req.method ?? "GET",
						path: req.url ?? "/",
						headers: hdrs,
						payload: Buffer.concat(chunks).toString("utf8").slice(0, MAX_CAPTURE_BYTES),
						receivedAt: new Date().toISOString(),
					});
					if (events.length > 200) events.shift();
					if (!res.writableEnded) {
						res.writeHead(200, { "content-type": "text/plain" });
						res.end("ok");
					}
				});
			});
			server.on("connection", (sock) => {
				sockets.add(sock);
				sock.on("close", () => sockets.delete(sock));
				sock.on("error", () => sockets.delete(sock));
			});
			await new Promise<void>((resolve, reject) => {
				server.once("error", reject);
				server.listen(port, host, () => resolve());
			});
			const addr = server.address();
			const boundPort = typeof addr === "object" && addr ? addr.port : port;
			const info: ListenerInfo = { id, protocol, host, port: boundPort, startedAt: new Date().toISOString(), eventCount: 0 };
			this.listeners.set(id, { info, server, sockets, events });
			return info;
		}

		const server = createTcpServer((socket) => {
			sockets.add(socket);
			const chunks: Buffer[] = [];
			let captured = 0;
			socket.on("error", () => {
				sockets.delete(socket);
			});
			socket.on("close", () => {
				sockets.delete(socket);
			});
			socket.on("data", (c: Buffer) => {
				if (captured >= MAX_CAPTURE_BYTES) return;
				const remaining = MAX_CAPTURE_BYTES - captured;
				chunks.push(c.length > remaining ? c.subarray(0, remaining) : c);
				captured += Math.min(c.length, remaining);
			});
			socket.on("end", () => {
				events.push({
					id: ++eventSeq,
					listenerId: id,
					protocol: "tcp",
					remoteAddress: socket.remoteAddress ?? "",
					payload: Buffer.concat(chunks).toString("utf8").slice(0, MAX_CAPTURE_BYTES),
					receivedAt: new Date().toISOString(),
				});
				if (events.length > 200) events.shift();
			});
		});
		await new Promise<void>((resolve, reject) => {
			server.once("error", reject);
			server.listen(port, host, () => resolve());
		});
		const addr = server.address();
		const boundPort = typeof addr === "object" && addr ? addr.port : port;
		const info: ListenerInfo = { id, protocol, host, port: boundPort, startedAt: new Date().toISOString(), eventCount: 0 };
		this.listeners.set(id, { info, server, sockets, events });
		return info;
	}

	async stop(id: string): Promise<boolean> {
		const active = this.listeners.get(id);
		if (!active) return false;
		for (const sock of active.sockets) {
			sock.destroy();
		}
		active.sockets.clear();
		if ("closeAllConnections" in active.server && typeof active.server.closeAllConnections === "function") {
			active.server.closeAllConnections();
		}
		await new Promise<void>((resolve) => active.server.close(() => resolve()));
		this.listeners.delete(id);
		return true;
	}

	async stopAll(): Promise<void> {
		for (const id of [...this.listeners.keys()]) {
			await this.stop(id);
		}
	}

	listSessions(id?: string): { listeners: ListenerInfo[]; events: ListenerCallbackEvent[] } {
		const listeners: ListenerInfo[] = [];
		const events: ListenerCallbackEvent[] = [];
		for (const [k, v] of this.listeners.entries()) {
			if (id && k !== id) continue;
			listeners.push({ ...v.info, eventCount: v.events.length });
			events.push(...v.events);
		}
		return { listeners, events };
	}
}
