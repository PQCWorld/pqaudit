import { describe, it, expect, beforeAll, afterAll } from "vitest";
import {
  createServer,
  createSecureContext,
  connect,
  type Server,
  type TlsOptions,
} from "node:tls";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scanEndpoints } from "./network-scanner.js";
import type { Finding } from "../types.js";

/**
 * Live TLS 1.3 handshakes against local servers: one that accepts only the
 * hybrid X25519MLKEM768 group, one that accepts only classical X25519.
 *
 * Hybrid key exchange needs OpenSSL ≥ 3.5 (Node 24, and late Node 22.x
 * builds). Naming the negotiated hybrid group needs Node ≥ 24 — older Node
 * returns {} from getEphemeralKeyInfo(). Without these the hybrid tests skip,
 * unless PQAUDIT_REQUIRE_PQ_TLS=1 (set in CI for Node 24), where they fail.
 */

const REQUIRE = process.env.PQAUDIT_REQUIRE_PQ_TLS === "1";

function supportsHybridGroup(): boolean {
  try {
    createSecureContext({ ecdhCurve: "X25519MLKEM768" });
    return true;
  } catch {
    return false;
  }
}

const HYBRID = supportsHybridGroup();

let dir: string;
let key: Buffer;
let cert: Buffer;
const servers: Server[] = [];

async function startServer(groups: string): Promise<number> {
  const options: TlsOptions = {
    key,
    cert,
    ecdhCurve: groups,
    minVersion: "TLSv1.3",
  };
  const server = createServer(options, (socket) => socket.end());
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  return typeof addr === "object" && addr ? addr.port : 0;
}

/** Does this Node report the negotiated group name for a hybrid handshake? */
async function reportsHybridGroupName(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = connect(
      { host: "127.0.0.1", port, rejectUnauthorized: false, ecdhCurve: "X25519MLKEM768" },
      () => {
        const info = socket.getEphemeralKeyInfo() as { name?: string } | null;
        socket.end();
        resolve(Boolean(info?.name));
      },
    );
    socket.on("error", () => resolve(false));
  });
}

async function kexFinding(port: number): Promise<Finding | undefined> {
  const findings = await scanEndpoints([{ host: "127.0.0.1", port, protocol: "tls" }], 5000);
  return findings.find((f) => f.ruleId === "NET_TLS_KEX");
}

let hybridPort = 0;
let classicalPort = 0;
let namesHybrid = false;

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), "pqaudit-tls-"));
  execFileSync("openssl", [
    "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
    "-keyout", join(dir, "key.pem"), "-out", join(dir, "cert.pem"),
    "-days", "1", "-nodes", "-subj", "/CN=localhost",
  ], { stdio: "ignore" });
  key = readFileSync(join(dir, "key.pem"));
  cert = readFileSync(join(dir, "cert.pem"));

  classicalPort = await startServer("X25519");
  if (HYBRID) {
    hybridPort = await startServer("X25519MLKEM768");
    namesHybrid = await reportsHybridGroupName(hybridPort);
  }
});

afterAll(() => {
  for (const s of servers) s.close();
  if (dir) rmSync(dir, { recursive: true, force: true });
});

describe("live TLS 1.3 key-exchange probing", () => {
  it("runtime capability matches CI requirements", () => {
    if (!REQUIRE) return;
    expect(HYBRID, `OpenSSL ${process.versions.openssl} cannot offer X25519MLKEM768`).toBe(true);
    expect(namesHybrid, `Node ${process.version} does not report hybrid group names`).toBe(true);
  });

  it.runIf(HYBRID)("detects a negotiated hybrid X25519MLKEM768 group", async () => {
    if (!namesHybrid && !REQUIRE) {
      // Older Node: the handshake is hybrid but unnamed — must not be called classical
      const f = await kexFinding(hybridPort);
      expect(f?.severity).toBe("low");
      expect(f?.description).toMatch(/not reported by this Node/);
      return;
    }
    const f = await kexFinding(hybridPort);
    expect(f).toMatchObject({
      severity: "safe",
      algorithm: "Hybrid PQ KEM",
      detectionMethod: "network",
      confidence: 1,
    });
    expect(f?.location.snippet).toContain("X25519MLKEM768");
  });

  it("reports a classical-only TLS 1.3 server as quantum-vulnerable", async () => {
    const f = await kexFinding(classicalPort);
    expect(f?.algorithm).toBe("ECDH");
    expect(f?.location.snippet).toContain("X25519");
    if (HYBRID) {
      // We offered the hybrid group and the server declined it
      expect(f?.severity).toBe("critical");
      expect(f?.description).toMatch(/does not support post-quantum/);
    } else {
      // We could not offer it, so server capability is unknown
      expect(f?.severity).toBe("high");
      expect(f?.description).toMatch(/could not offer X25519MLKEM768/);
    }
  });

  it("does not report TLS 1.3 itself as quantum-safe without the key exchange", async () => {
    const findings = await scanEndpoints([{ host: "127.0.0.1", port: classicalPort, protocol: "tls" }], 5000);
    const protocol = findings.find((f) => f.ruleId === "NET_TLS_PROTOCOL");
    expect(protocol?.description).toMatch(/prerequisite/);
    expect(findings.some((f) => f.severity === "critical")).toBe(true);
  });
});
