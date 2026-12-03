import { describe, it, expect, afterAll } from "vitest";
import { createServer, type Server, type Socket } from "node:net";
import { spawn, execFileSync, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { scanEndpoints, parseKexInit, classifySshKexInit } from "./network-scanner.js";
import type { Finding } from "../types.js";

// --- Helpers -----------------------------------------------------------------

/** Build an SSH binary packet carrying SSH_MSG_KEXINIT (RFC 4253 §6, §7.1) */
function buildKexInit(lists: Partial<Record<"kex" | "hostKey" | "ciphers" | "macs", string>>, msgType = 20): Buffer {
  const nameList = (s: string) => {
    const b = Buffer.from(s, "ascii");
    const len = Buffer.alloc(4);
    len.writeUInt32BE(b.length);
    return Buffer.concat([len, b]);
  };
  const ciphers = lists.ciphers ?? "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com";
  const macs = lists.macs ?? "hmac-sha2-256-etm@openssh.com";
  const payload = Buffer.concat([
    Buffer.from([msgType]),
    randomBytes(16),
    nameList(lists.kex ?? ""),
    nameList(lists.hostKey ?? "ssh-ed25519"),
    nameList(ciphers), nameList(ciphers),
    nameList(macs), nameList(macs),
    nameList("none"), nameList("none"),
    nameList(""), nameList(""),
    Buffer.from([0, 0, 0, 0, 0]), // first_kex_packet_follows + reserved
  ]);
  // padding: ≥ 4 bytes, total (length field + padding byte + payload + padding) multiple of 8
  let padding = 8 - ((5 + payload.length) % 8);
  if (padding < 4) padding += 8;
  const header = Buffer.alloc(5);
  header.writeUInt32BE(1 + payload.length + padding);
  header[4] = padding;
  return Buffer.concat([header, payload, Buffer.alloc(padding)]);
}

interface FakeSshOptions {
  preBanner?: string[];
  banner?: string;
  kexinit?: Buffer | null;
  /** Write the response one byte at a time */
  trickle?: boolean;
}

const servers: Server[] = [];
const clientBanners: string[] = [];

/** A scripted SSH server: banner, then (after the client's banner) a KEXINIT */
async function fakeSsh(opts: FakeSshOptions): Promise<number> {
  const server = createServer((socket: Socket) => {
    // Writes are queued so trickled bytes from consecutive writes never interleave
    let queue = Promise.resolve();
    const write = (data: Buffer) => {
      queue = queue.then(async () => {
        if (!opts.trickle) return void socket.write(data);
        for (const byte of data) {
          if (socket.destroyed) return;
          socket.write(Buffer.from([byte]));
          await new Promise((r) => setImmediate(r));
        }
      });
      return queue;
    };
    void write(Buffer.from([...(opts.preBanner ?? []), opts.banner ?? "SSH-2.0-OpenSSH_10.0"].map((l) => `${l}\r\n`).join("")));
    let got = "";
    socket.on("data", (d) => {
      got += d.toString("latin1");
      if (got.includes("\n")) {
        clientBanners.push(got.split("\n")[0].trim());
        if (opts.kexinit) void write(opts.kexinit);
      }
    });
    socket.on("error", () => {});
  });
  servers.push(server);
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const addr = server.address();
  return typeof addr === "object" && addr ? addr.port : 0;
}

async function probe(port: number, timeout = 3000): Promise<Finding[]> {
  return scanEndpoints([{ host: "127.0.0.1", port, protocol: "ssh" }], timeout);
}

const byRule = (findings: Finding[], ruleId: string) => findings.find((f) => f.ruleId === ruleId);

// Real-world offers captured from github.com (Dec 2026)
const GITHUB_KEX =
  "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,kex-strict-s-v00@openssh.com";
const GITHUB_HOSTKEYS = "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256,ssh-rsa";

afterAll(() => {
  for (const s of servers) s.close();
});

// --- KEXINIT parsing and classification --------------------------------------

describe("SSH KEXINIT parsing", () => {
  it("parses all algorithm name-lists", () => {
    const init = parseKexInit(buildKexInit({ kex: GITHUB_KEX, hostKey: GITHUB_HOSTKEYS }));
    expect(init?.kex).toEqual(GITHUB_KEX.split(","));
    expect(init?.hostKey).toEqual(GITHUB_HOSTKEYS.split(","));
    expect(init?.ciphers).toContain("chacha20-poly1305@openssh.com");
  });

  it("rejects truncated, oversized and non-KEXINIT packets", () => {
    const good = buildKexInit({ kex: "curve25519-sha256" });
    expect(parseKexInit(good.subarray(0, good.length - 10))).toBeNull();
    const huge = Buffer.from(good);
    huge.writeUInt32BE(1_000_000);
    expect(parseKexInit(huge)).toBeNull();
    expect(parseKexInit(buildKexInit({ kex: "curve25519-sha256" }, 21))).toBeNull();
  });

  it("classifies a PQ-capable server with classical fallback", () => {
    const f = classifySshKexInit("ssh://x:22", "SSH-2.0-test", {
      kex: GITHUB_KEX.split(","), hostKey: GITHUB_HOSTKEYS.split(","), ciphers: [], macs: [],
    });
    expect(byRule(f, "NET_SSH_KEX")).toMatchObject({ severity: "safe", algorithm: "Hybrid PQ KEM" });
    expect(byRule(f, "NET_SSH_KEX")?.description).toMatch(/mlkem768x25519-sha256/);
    expect(byRule(f, "NET_SSH_KEX_FALLBACK")).toMatchObject({ severity: "low", algorithm: "ECDH" });
    // the kex-strict pseudo-algorithm is not an algorithm
    expect(byRule(f, "NET_SSH_KEX_FALLBACK")?.description).not.toMatch(/kex-strict/);
    expect(byRule(f, "NET_SSH_HOSTKEY")).toMatchObject({ severity: "critical", algorithm: "Ed25519" });
    expect(byRule(f, "NET_SSH_WEAK_ALGORITHMS")?.description).toMatch(/ssh-rsa/);
  });

  it("PQ-only key exchange has no fallback finding", () => {
    const f = classifySshKexInit("ssh://x:22", "SSH-2.0-test", {
      kex: ["mlkem768x25519-sha256", "kex-strict-s-v00@openssh.com"], hostKey: ["ssh-ed25519"], ciphers: [], macs: [],
    });
    expect(byRule(f, "NET_SSH_KEX")?.severity).toBe("safe");
    expect(byRule(f, "NET_SSH_KEX_FALLBACK")).toBeUndefined();
    expect(byRule(f, "NET_SSH_WEAK_ALGORITHMS")).toBeUndefined();
  });

  it("classical-only key exchange is critical, labelled ECDH or DH", () => {
    const ecdh = classifySshKexInit("ssh://x:22", "b", { kex: ["curve25519-sha256"], hostKey: [], ciphers: [], macs: [] });
    expect(byRule(ecdh, "NET_SSH_KEX")).toMatchObject({ severity: "critical", algorithm: "ECDH" });
    const dh = classifySshKexInit("ssh://x:22", "b", { kex: ["diffie-hellman-group16-sha512"], hostKey: [], ciphers: [], macs: [] });
    expect(byRule(dh, "NET_SSH_KEX")).toMatchObject({ severity: "critical", algorithm: "DH" });
  });

  it("recognises post-quantum host keys", () => {
    const f = classifySshKexInit("ssh://x:22", "b", {
      kex: ["mlkem768x25519-sha256"], hostKey: ["ssh-mldsa65@openssh.com"], ciphers: [], macs: [],
    });
    expect(byRule(f, "NET_SSH_HOSTKEY_PQC")?.severity).toBe("safe");
    expect(byRule(f, "NET_SSH_HOSTKEY")).toBeUndefined();
  });

  it("flags classically weak legacy algorithms", () => {
    const f = classifySshKexInit("ssh://x:22", "b", {
      kex: ["mlkem768x25519-sha256", "diffie-hellman-group1-sha1"],
      hostKey: ["ssh-dss"], ciphers: ["3des-cbc", "aes256-ctr"], macs: ["hmac-md5"],
    });
    const weak = byRule(f, "NET_SSH_WEAK_ALGORITHMS");
    expect(weak?.severity).toBe("medium");
    for (const a of ["diffie-hellman-group1-sha1", "ssh-dss", "3des-cbc", "hmac-md5"]) {
      expect(weak?.description).toContain(a);
    }
    expect(weak?.description).not.toContain("aes256-ctr");
  });
});

// --- Probe over real sockets (scripted server) -----------------------------

describe("SSH probe against a scripted server", () => {
  it("sends its own version string and reads the server's offer", async () => {
    const port = await fakeSsh({ kexinit: buildKexInit({ kex: GITHUB_KEX, hostKey: GITHUB_HOSTKEYS }) });
    const findings = await probe(port);
    expect(byRule(findings, "NET_SSH_KEX")?.severity).toBe("safe");
    expect(byRule(findings, "NET_SSH_KEX")?.location.snippet).toMatch(/^SSH-2\.0-OpenSSH_10\.0/);
    expect(clientBanners.some((b) => b.startsWith("SSH-2.0-pqaudit_"))).toBe(true);
  });

  it("tolerates pre-banner lines and byte-by-byte delivery", async () => {
    const port = await fakeSsh({
      preBanner: ["Welcome to the jump host", "Authorized use only"],
      kexinit: buildKexInit({ kex: "curve25519-sha256,ecdh-sha2-nistp256" }),
      trickle: true,
    });
    const findings = await probe(port);
    expect(byRule(findings, "NET_SSH_KEX")).toMatchObject({ severity: "critical", algorithm: "ECDH" });
  });

  it("falls back to the banner when no KEXINIT arrives", async () => {
    const port = await fakeSsh({ kexinit: null });
    const findings = await probe(port, 300);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ ruleId: "NET_SSH_SERVER", severity: "high", confidence: 0.6 });
  });

  it("falls back to the banner on a malformed packet", async () => {
    const port = await fakeSsh({ kexinit: buildKexInit({ kex: "curve25519-sha256" }, 99) });
    const findings = await probe(port);
    expect(findings.map((f) => f.ruleId)).toEqual(["NET_SSH_SERVER"]);
  });
});

// --- Interop with a real OpenSSH sshd ----------------------------------------

/**
 * Starts the system sshd unprivileged on a free port. Skips when sshd is not
 * installed, unless PQAUDIT_REQUIRE_SSHD=1 (set in CI, which installs it).
 */
const REQUIRE_SSHD = process.env.PQAUDIT_REQUIRE_SSHD === "1";
const SSHD = ["/usr/sbin/sshd", "/usr/local/sbin/sshd", "/opt/homebrew/sbin/sshd"].find((p) => existsSync(p));

async function freePort(): Promise<number> {
  const s = createServer();
  await new Promise<void>((r) => s.listen(0, "127.0.0.1", r));
  const addr = s.address();
  await new Promise((r) => s.close(r));
  return typeof addr === "object" && addr ? addr.port : 0;
}

async function startSshd(extraConfig: string): Promise<{ port: number; proc: ChildProcess; dir: string }> {
  const dir = mkdtempSync(join(tmpdir(), "pqaudit-sshd-"));
  execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", join(dir, "host_ed25519")]);
  const port = await freePort();
  writeFileSync(
    join(dir, "sshd_config"),
    [`Port ${port}`, "ListenAddress 127.0.0.1", `HostKey ${join(dir, "host_ed25519")}`, "PidFile none", "StrictModes no", extraConfig].join("\n") + "\n",
  );
  const proc = spawn(SSHD!, ["-D", "-e", "-f", join(dir, "sshd_config")], { stdio: ["ignore", "ignore", "pipe"] });
  await new Promise<void>((resolve, reject) => {
    let log = "";
    const t = setTimeout(() => reject(new Error(`sshd did not start: ${log}`)), 5000);
    proc.stderr!.on("data", (d) => {
      log += d;
      if (/Server listening/.test(log)) {
        clearTimeout(t);
        resolve();
      }
    });
    proc.on("exit", (code) => reject(new Error(`sshd exited (${code}): ${log}`)));
  });
  return { port, proc, dir };
}

describe.runIf(SSHD || REQUIRE_SSHD)("SSH probe against a real OpenSSH sshd", () => {
  const started: { proc: ChildProcess; dir: string }[] = [];
  afterAll(() => {
    for (const { proc, dir } of started) {
      proc.kill();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("is available when required", () => {
    expect(SSHD, "sshd not found but PQAUDIT_REQUIRE_SSHD=1").toBeTruthy();
  });

  it("reads the default offer of a real sshd", async () => {
    const s = await startSshd("");
    started.push(s);
    const findings = await probe(s.port);
    const kex = byRule(findings, "NET_SSH_KEX");
    const version = /OpenSSH_(\d+)\.(\d+)/.exec(kex?.location.snippet ?? "");
    expect(version, "banner should identify OpenSSH").not.toBeNull();
    const [major, minor] = [Number(version![1]), Number(version![2])];
    // sntrup761x25519 is offered by default since OpenSSH 9.0, ML-KEM since 9.9
    if (major >= 9) {
      expect(kex?.severity).toBe("safe");
      if (major > 9 || minor >= 9) expect(kex?.description).toContain("mlkem768x25519-sha256");
    } else {
      expect(kex?.severity).toBe("critical");
    }
    expect(byRule(findings, "NET_SSH_HOSTKEY")?.algorithm).toBe("Ed25519");
  });

  it("reports a real sshd restricted to classical key exchange as critical", async () => {
    const s = await startSshd("KexAlgorithms curve25519-sha256");
    started.push(s);
    const findings = await probe(s.port);
    expect(byRule(findings, "NET_SSH_KEX")).toMatchObject({ severity: "critical", algorithm: "ECDH" });
    expect(byRule(findings, "NET_SSH_KEX")?.description).toContain("curve25519-sha256");
  });
});
