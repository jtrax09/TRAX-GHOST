import express from "express";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import path from "node:path";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const OSINT_API_HOST = "127.0.0.1";
const TRAX_DIR = path.resolve(__dirname, "TRAX-GHOST");
const VENV_DIR = path.join(TRAX_DIR, ".venv");

function resolvePythonBin(): { pyCmd: string; venvBinDir: string | null } {
  if (process.env.PYTHON_BIN) {
    return { pyCmd: process.env.PYTHON_BIN, venvBinDir: null };
  }
  const unixVenvPy = path.join(VENV_DIR, "bin", "python");
  if (fs.existsSync(unixVenvPy)) {
    return { pyCmd: unixVenvPy, venvBinDir: path.dirname(unixVenvPy) };
  }
  const winVenvPy = path.join(VENV_DIR, "Scripts", "python.exe");
  if (fs.existsSync(winVenvPy)) {
    return { pyCmd: winVenvPy, venvBinDir: path.dirname(winVenvPy) };
  }
  return {
    pyCmd: process.platform === "win32" ? "python" : "python3",
    venvBinDir: null,
  };
}

function hasCorePythonPackages(pyCmd: string): boolean {
  const probe = spawnSync(
    pyCmd,
    ["-c", "import fastapi, uvicorn, sqlalchemy, psutil, ghost.osint.api.app"],
    {
      cwd: TRAX_DIR,
      env: { ...process.env, PYTHONPATH: TRAX_DIR },
      stdio: "ignore",
      timeout: 8000,
    },
  );
  return probe.status === 0;
}

function runShellAsync(cmd: string, cwd = __dirname): Promise<void> {
  return new Promise((resolve, reject) => {
    const child = spawn("sh", ["-c", cmd], {
      cwd,
      env: { ...process.env, DEBIAN_FRONTEND: "noninteractive" },
      stdio: ["ignore", "pipe", "pipe"],
    });
    child.stdout?.on("data", (d: Buffer) => process.stdout.write(`[osint-setup] ${d.toString()}`));
    child.stderr?.on("data", (d: Buffer) => process.stderr.write(`[osint-setup] ${d.toString()}`));
    child.on("error", reject);
    child.on("exit", (code) => {
      if (code === 0) resolve();
      else reject(new Error(`Command exited with code ${code}: ${cmd}`));
    });
  });
}

let extrasInstallStarted = false;

function ensureOptionalOsintExtrasInBackground(venvPy: string): void {
  if (extrasInstallStarted || process.platform === "win32") return;
  extrasInstallStarted = true;
  const script = [
    `if ! "${venvPy}" -c "import sherlock_project, holehe, maigret, social_analyzer" 2>/dev/null; then`,
    `  "${venvPy}" -m pip install -q -r "${path.join(TRAX_DIR, "requirements-osint.txt")}" || true`,
    `fi`,
    `if ! command -v exiftool >/dev/null 2>&1 || ! command -v whois >/dev/null 2>&1 || ! command -v dig >/dev/null 2>&1; then`,
    `  if command -v apt-get >/dev/null 2>&1; then`,
    `    dpkg --force-confdef --force-confold --configure -a >/dev/null 2>&1 || true`,
    `    apt-get update -qq && apt-get install -y -qq libimage-exiftool-perl dnsutils whois >/dev/null 2>&1 || true`,
    `  fi`,
    `fi`,
  ].join("\n");
  void runShellAsync(script, TRAX_DIR).catch((err) => {
    console.error("[osint-setup] optional extras warning:", err);
  });
}

async function ensurePythonEnvironment(): Promise<void> {
  const { pyCmd } = resolvePythonBin();
  if (hasCorePythonPackages(pyCmd)) {
    ensureOptionalOsintExtrasInBackground(pyCmd);
    return;
  }

  console.log("[osint-setup] Bootstrapping TRAX GHOST Python environment...");
  const systemPy = process.platform === "win32" ? "python" : "python3";
  const venvPy =
    process.platform === "win32"
      ? path.join(VENV_DIR, "Scripts", "python.exe")
      : path.join(VENV_DIR, "bin", "python");

  if (!fs.existsSync(venvPy)) {
    const createScript = [
      `"${systemPy}" -m venv "${VENV_DIR}" 2>/dev/null || (`,
      `  "${systemPy}" -m venv --without-pip "${VENV_DIR}" &&`,
      `  curl -fsSL https://bootstrap.pypa.io/get-pip.py | "${venvPy}"`,
      `)`,
    ].join(" ");
    await runShellAsync(createScript, TRAX_DIR);
  } else {
    const pipCheck = spawnSync(venvPy, ["-m", "pip", "--version"], { stdio: "ignore" });
    if (pipCheck.status !== 0) {
      await runShellAsync(`curl -fsSL https://bootstrap.pypa.io/get-pip.py | "${venvPy}"`, TRAX_DIR);
    }
  }

  await runShellAsync(
    `"${venvPy}" -m pip install -q -r "${path.join(TRAX_DIR, "requirements.txt")}" -e "${TRAX_DIR}"`,
    TRAX_DIR,
  );
  console.log("[osint-setup] Core Python backend ready.");
  ensureOptionalOsintExtrasInBackground(venvPy);
}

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

async function waitForPort(
  host: string,
  port: number,
  proc: ChildProcess,
  timeoutMs = 20000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) {
      throw new Error(`OSINT FastAPI backend exited early with code ${proc.exitCode}`);
    }
    if (await checkPortOpen(host, port)) {
      return;
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`OSINT FastAPI backend failed to bind ${host}:${port} within ${timeoutMs}ms`);
}

function startPythonBackend(apiPort: number): { proc: ChildProcess } {
  const { pyCmd, venvBinDir } = resolvePythonBin();
  const basePath = process.env.PATH || "";
  const effectivePath = venvBinDir ? `${venvBinDir}${path.delimiter}${basePath}` : basePath;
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
      env: { ...process.env, PATH: effectivePath, PYTHONUNBUFFERED: "1", PYTHONPATH: TRAX_DIR },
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
      const status = targetRes.statusCode || 500;
      res.writeHead(status, respHeaders);
      targetRes.pipe(res, { end: true });
    },
  );

  // Return 500 instead of 502/503/504 so upstream reverse proxies do not replace JSON with HTML error pages.
  targetReq.on("error", (err) => {
    if (!res.headersSent) {
      res.status(500).json({ detail: `OSINT backend unavailable: ${err.message}` });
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
  let startingPromise: Promise<void> | null = null;
  let lastStartupError = "";

  const ensureBackendRunning = async (): Promise<boolean> => {
    if (await checkPortOpen(OSINT_API_HOST, apiPort)) {
      lastStartupError = "";
      return true;
    }
    if (!startingPromise) {
      startingPromise = (async () => {
        try {
          if (!(await checkPortOpen(OSINT_API_HOST, apiPort))) {
            await ensurePythonEnvironment();
            const started = startPythonBackend(apiPort);
            backendProc = started.proc;
            await waitForPort(OSINT_API_HOST, apiPort, started.proc, 25000);
            lastStartupError = "";
          }
        } catch (err) {
          lastStartupError = err instanceof Error ? err.message : String(err);
          console.error("[osint-api] startup error:", err);
        } finally {
          startingPromise = null;
        }
      })();
    }
    await Promise.race([
      startingPromise,
      new Promise<void>((resolve) => setTimeout(resolve, 3500)),
    ]);
    return checkPortOpen(OSINT_API_HOST, apiPort);
  };

  void ensureBackendRunning();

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
    const ready = await ensureBackendRunning();
    if (!ready) {
      res.status(424).json({
        detail: lastStartupError
          ? `OSINT backend startup failed: ${lastStartupError}`
          : "TRAX GHOST Python OSINT backend is initializing. Retrying automatically...",
        initializing: !lastStartupError,
      });
      return;
    }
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
      void ensureBackendRunning().then((ready) => {
        if (ready) {
          proxyWebSocketUpgrade(req, socket as net.Socket, head, apiPort);
        } else {
          socket.destroy();
        }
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
