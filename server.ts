import express from "express";
import http from "node:http";
import net from "node:net";
import path from "node:path";
import { spawn, type ChildProcess } from "node:child_process";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const OSINT_API_HOST = "127.0.0.1";
const TRAX_DIR = path.resolve(__dirname, "TRAX-GHOST");

function checkPortOpen(host: string, port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const sock = net.connect({ host, port });
    sock.once("connect", () => {
      sock.destroy();
      resolve(true);
    });
    sock.once("error", () => {
      sock.destroy();
      resolve(false);
    });
  });
}

function findFreePort(preferred: number): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", () => {
      const fallback = net.createServer();
      fallback.unref();
      fallback.on("error", reject);
      fallback.listen(0, OSINT_API_HOST, () => {
        const addr = fallback.address();
        const port = typeof addr === "object" && addr ? addr.port : 8765;
        fallback.close(() => resolve(port));
      });
    });
    srv.listen(preferred, OSINT_API_HOST, () => {
      srv.close(() => resolve(preferred));
    });
  });
}

async function waitForPort(host: string, port: number, timeoutMs = 20000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await checkPortOpen(host, port)) {
      return;
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`OSINT FastAPI backend failed to bind ${host}:${port} within ${timeoutMs}ms`);
}

function startPythonBackend(apiPort: number): { proc: ChildProcess } {
  const pyCmd = process.env.PYTHON_BIN || (process.platform === "win32" ? "python" : "python3");
  const proc = spawn(
    pyCmd,
    [
      "-m",
      "uvicorn",
      "ghost.osint.api.app:app",
      "--host",
      OSINT_API_HOST,
      "--port",
      String(apiPort),
    ],
    {
      cwd: TRAX_DIR,
      env: { ...process.env, PYTHONUNBUFFERED: "1", PYTHONPATH: TRAX_DIR },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );

  proc.stdout?.on("data", (chunk: Buffer) => {
    process.stdout.write(`[osint-api] ${chunk.toString()}`);
  });
  proc.stderr?.on("data", (chunk: Buffer) => {
    process.stderr.write(`[osint-api] ${chunk.toString()}`);
  });
  proc.on("exit", (code) => {
    if (code !== null && code !== 0) {
      console.error(`[osint-api] exited with code ${code}`);
    }
  });
  return { proc };
}

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailers",
  "transfer-encoding",
  "upgrade",
  "http2-settings",
  "proxy-connection",
]);

function stripHopByHopHeaders(
  headers: http.IncomingHttpHeaders,
  preserveTransferEncoding = false,
): http.OutgoingHttpHeaders {
  const connectionHeader = typeof headers.connection === "string" ? headers.connection : "";
  const extraHop = new Set(
    connectionHeader
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
  );
  const out: http.OutgoingHttpHeaders = {};
  for (const [k, v] of Object.entries(headers)) {
    const lk = k.toLowerCase();
    if (lk === "transfer-encoding" && preserveTransferEncoding) {
      out[k] = v;
      continue;
    }
    if (HOP_BY_HOP_HEADERS.has(lk) || extraHop.has(lk)) {
      continue;
    }
    out[k] = v;
  }
  return out;
}

function proxyHttpRequest(
  req: express.Request,
  res: express.Response,
  apiPort: number,
): void {
  const fwdHeaders = stripHopByHopHeaders(req.headers, true);
  fwdHeaders.host = `${OSINT_API_HOST}:${apiPort}`;

  const targetReq = http.request(
    {
      hostname: OSINT_API_HOST,
      port: apiPort,
      path: req.originalUrl,
      method: req.method,
      headers: fwdHeaders,
    },
    (targetRes) => {
      const respHeaders = stripHopByHopHeaders(targetRes.headers, false);
      res.writeHead(targetRes.statusCode || 502, respHeaders);
      targetRes.pipe(res, { end: true });
    },
  );

  targetReq.on("error", (err) => {
    if (!res.headersSent) {
      res.status(502).json({ detail: `OSINT backend unavailable: ${err.message}` });
    } else {
      res.end();
    }
  });

  req.pipe(targetReq, { end: true });
}

function proxyWebSocketUpgrade(
  req: http.IncomingMessage,
  socket: net.Socket,
  head: Buffer,
  apiPort: number,
): void {
  const upstream = net.connect(apiPort, OSINT_API_HOST, () => {
    const rawHeaders = Object.entries({
      ...req.headers,
      host: `${OSINT_API_HOST}:${apiPort}`,
    })
      .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(", ") : v}`)
      .join("\r\n");
    const handshake = `${req.method || "GET"} ${req.url || "/"} HTTP/${req.httpVersion || "1.1"}\r\n${rawHeaders}\r\n\r\n`;
    upstream.write(handshake);
    if (head.length > 0) {
      upstream.write(head);
    }
    upstream.pipe(socket);
    socket.pipe(upstream);
  });

  upstream.on("error", () => {
    socket.destroy();
  });
  socket.on("error", () => {
    upstream.destroy();
  });
}

async function main(): Promise<void> {
  const apiPort = process.env.OSINT_API_PORT
    ? Number(process.env.OSINT_API_PORT)
    : await findFreePort(8765);

  let backendProc: ChildProcess | null = null;
  const backendReadyPromise: Promise<void> = (async () => {
    if (!(await checkPortOpen(OSINT_API_HOST, apiPort))) {
      backendProc = startPythonBackend(apiPort).proc;
      await waitForPort(OSINT_API_HOST, apiPort, 25000);
    }
  })().catch((err) => {
    console.error("[osint-api] startup error:", err);
  });

  const cleanup = () => {
    if (backendProc && !backendProc.killed) {
      backendProc.kill("SIGTERM");
    }
  };
  process.on("SIGINT", () => {
    cleanup();
    process.exit(0);
  });
  process.on("SIGTERM", () => {
    cleanup();
    process.exit(0);
  });
  process.on("exit", cleanup);

  const app = express();
  app.disable("x-powered-by");

  app.use("/api/osint", async (req, res) => {
    await backendReadyPromise;
    proxyHttpRequest(req, res, apiPort);
  });

  const isProd = process.env.NODE_ENV === "production";
  let viteMiddleware: express.RequestHandler | null = null;
  let viteReadyPromise: Promise<void> = Promise.resolve();

  if (isProd) {
    const distDir = path.resolve(__dirname, "dist");
    app.use(express.static(distDir));
    app.get("*", (_req, res) => {
      res.sendFile(path.join(distDir, "index.html"));
    });
  } else {
    viteReadyPromise = (async () => {
      const { createServer: createViteServer } = await import("vite");
      const vite = await createViteServer({
        server: {
          middlewareMode: true,
          hmr: process.env.DISABLE_HMR === "true" ? false : undefined,
        },
        appType: "spa",
      });
      viteMiddleware = vite.middlewares;
    })();
    app.use(async (req, res, next) => {
      await viteReadyPromise;
      if (viteMiddleware) {
        viteMiddleware(req, res, next);
      } else {
        next();
      }
    });
  }

  const server = http.createServer(app);
  server.on("upgrade", (req, socket, head) => {
    if (req.url && req.url.startsWith("/ws/osint/")) {
      void backendReadyPromise.then(() => {
        proxyWebSocketUpgrade(req, socket as net.Socket, head, apiPort);
      });
    } else {
      socket.destroy();
    }
  });

  server.listen(PORT, "0.0.0.0", () => {
    console.log(`TRAX GHOST Web & OSINT Bridge listening on http://0.0.0.0:${PORT}`);
  });
}

main().catch((err) => {
  console.error("Failed to start TRAX GHOST server:", err);
  process.exit(1);
});
