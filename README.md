# pqaudit

[![CI](https://github.com/PQCWorld/pqaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/PQCWorld/pqaudit/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/pqaudit)](https://www.npmjs.com/package/pqaudit)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Node.js](https://img.shields.io/node/v/pqaudit)](https://nodejs.org)

Scan codebases for quantum-vulnerable cryptography. Get a clear picture of what needs to migrate before [Q-Day](https://en.wikipedia.org/wiki/Q-day).

![pqaudit demo](demo.gif)

pqaudit detects usage of RSA, ECDSA, Ed25519, ECDH, DH, and other algorithms broken by Shor's algorithm. It also identifies already-migrated PQC usage (ML-KEM, ML-DSA, SLH-DSA) so you can track migration progress. Output as human-readable text, JSON, [CycloneDX CBOM](https://cyclonedx.org/capabilities/cbom/), [SARIF](https://sarifweb.azurewebsites.net/) for GitHub Code Scanning, or a self-contained HTML report.

## Chronology: why migrate now

*Last updated: December 4, 2026.*

### The last few weeks

- **Dec 3, 2026: Cloudflare moves its "fully post-quantum" target from 2029 to 2027.** It cites the U.S. government statement from the day before and "AI-accelerated research". 73% of human connections to its network already use post-quantum encryption, and in 2027 it will require critical vendors to use post-quantum cryptography to protect its data. [Cloudflare](https://blog.cloudflare.com/project-quantum-leap)
- **Dec 2, 2026: NSA, CISA and ONCD issue a joint warning.** They say recent AI-driven advances in cryptanalysis "do not present an immediate and widespread threat" to current cryptography. NSA nonetheless urges agencies and contractors running National Security Systems to "immediately accelerate" their move to post-quantum cryptography. [The Record](https://therecord.media/cisa-oncd-nsa-cryptography-warnings-quantum-resistance-guidance), [Breaking Defense](https://breakingdefense.com/2026/12/nsa-urges-immediate-shift-to-post-quantum-encryption-for-national-security-systems/), [CISA](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)
- **Dec 2, 2026: Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle back that call.** Their joint statement urges organizations to adopt NIST's post-quantum standards and "accelerate the migration as soon as possible". [Joint statement](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography)
- **Nov 30, 2026: Anthropic publishes a theoretical quantum attack on structured lattices.** Structured lattices are the math under ML-KEM and ML-DSA. The algorithm is faster than earlier methods only at very large key sizes, and Anthropic says it has no "practical, real-world consequences for today's security systems". Anthropic still calls ML-KEM and ML-DSA "two of the strongest public key algorithms available", but says the results "lower our long-term confidence in structured lattices". [MIT Technology Review](https://www.technologyreview.com/2026/12/01/1150237/anthropics-bombshell-cryptography-breakthrough-is-kind-of-fine-actually/), [The Block](https://www.theblock.co/news/ecosystems/2026-12-01-a-complete-nothingburger-anthropic-releases-lattice-cryptography-research-says-findings-pose-no-practical-threat-today-448218)
- **Nov 30, 2026: An independent review finds no practical threat, with caveats.** The Cryptography Incident Review Group (CIRG) says Anthropic's attack "falls far short of compromising the current NIST standards" and costs far more than even 2^1000 quantum operations against the smallest parameter sets. It recommends continuing the transition and choosing "the highest security level each application can support". It also encourages hybrids that combine different mathematical foundations, and systems built so that "individual schemes can be replaced quickly". [CIRG](https://cirg.org/statements/1/)
- **Nov 25, 2026: The European Commission proposes the Quantum Act.** For public administrations covered by NIS2, digital procurement would have to be post-quantum six months after the Act enters into force. Where no suitable PQC solution exists, the buyer needs a documented migration plan. [European Commission](https://digital-strategy.ec.europa.eu/en/policies/quantum-act)
- **Oct 27, 2026: NIST finalizes IR 8547.** Every quantum-vulnerable public-key algorithm (RSA, ECDSA, EdDSA, ECDH, DH) is deprecated after 2030 and disallowed after 2035, at any key size. The 2024 draft's exemption for RSA-3072, P-256 and Ed25519 was dropped. [NIST](https://csrc.nist.gov/pubs/ir/8547)
- **Sep 29, 2026: BSI advises against new Classic McEliece deployments.** The advice follows significant cryptanalytic progress in 2026. There is still no practical attack on the recommended parameters, and existing use should be hybrid-only. BSI recommends ML-KEM or FrodoKEM instead, plus HQC once it is standardized. This shows that even the conservative non-lattice options get re-rated. [BSI](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/Notes_Classic_McEliece.html)

### How we got here

- **Aug 2024:** NIST publishes FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA).
- **Mar 2025:** NIST selects HQC, a code-based KEM that doesn't use lattices, as a backup to ML-KEM.
- **Apr 2025:** OpenSSL 3.5 and OpenSSH 10.0 ship hybrid ML-KEM key exchange on by default. Chrome and Firefox already negotiate X25519MLKEM768, and Safari follows with iOS/macOS 26 in Sep 2025.
- **Jun 2025:** The EU roadmap: every Member State starts migrating by end-2026, with high-risk systems done by end-2030.
- **Mar 31, 2026:** Google estimates that breaking ECDSA-256 takes [20x fewer qubits than previously thought](https://research.google/blog/safeguarding-cryptocurrency-by-disclosing-quantum-vulnerabilities-responsibly/): about 1,200 logical qubits.
- **Jun 22, 2026:** U.S. Executive Order 14412 requires federal high-value and high-impact systems to use post-quantum key establishment by Dec 31, 2030 and post-quantum signatures by Dec 31, 2031. Contractors follow through a FAR rule. [Cloudflare analysis](https://blog.cloudflare.com/post-quantum-eo-2026)

### What's next

| Date | Milestone |
|------|-----------|
| **Jan 1, 2027** | CNSA 2.0: new National Security System acquisitions must be compliant |
| **2027** | Cloudflare fully post-quantum; EU Quantum Act PQC procurement rule (6 months after entry into force) |
| **Dec 31, 2030** | EO 14412 key-establishment deadline; EU high-risk systems migrated; NIST deprecation of RSA/ECC |
| **Dec 31, 2031** | EO 14412 signature deadline |
| **2035** | NIST disallows RSA/ECC; CNSA 2.0 complete |

### Why this means converting now

- **Data recorded today can be decrypted later.** Traffic protected by RSA or ECDH key exchange can be stored now and decrypted once a large quantum computer exists ("harvest now, decrypt later"). The key-exchange migration protects data you are sending today, so it can't wait for that computer to appear.
- **The deadlines now carry legal and contractual weight.** In four weeks CNSA 2.0 starts gating National Security System procurement. The federal 2030/2031 deadlines and the EU procurement rule follow, and Cloudflare-style vendor mandates pass the requirement down supply chains to companies that never dealt with government guidance. `pqaudit --policy cnsa-2.0` (or `nist-ir-8547`, `eu-pqc-roadmap`) checks your code against these dates.
- **Attack estimates keep falling, and AI is speeding up the research.** Qubit estimates for breaking RSA and ECC have dropped repeatedly. Both governments and vendors now cite AI-assisted cryptanalysis as a reason to move faster.
- **The new algorithms won't be the last change, so you need an inventory.** The Anthropic result doesn't break ML-KEM, and BSI's McEliece note didn't break McEliece either. Both show that confidence in specific math can shift within months. Hybrid schemes (X25519MLKEM768) and backups that don't rely on lattices (HQC, SLH-DSA, LMS/XMSS) hedge against that. The lasting defense is knowing where every algorithm lives so you can swap it again. That inventory is the CBOM (`pqaudit --format cbom`).
- **The tools are ready.** Hybrid key exchange is already the default in OpenSSL 3.5, OpenSSH 10, Go 1.24 and every major browser. Most of the time, migrating means upgrading and changing configuration, not new cryptographic engineering. `pqaudit` shows which code, configs, certificates and endpoints still lag behind.

## Install

```bash
npx pqaudit ./my-project
```

Or install globally:

```bash
npm install -g pqaudit
pqaudit ./my-project
```

## Usage

```bash
# Scan current directory, human-readable output
pqaudit .

# Only show critical and high findings
pqaudit ./src --severity high

# Generate CycloneDX CBOM
pqaudit . --format cbom --output cbom.json

# Generate SARIF for GitHub Code Scanning
pqaudit . --format sarif --output results.sarif

# CI mode — exit code 1 if critical/high findings exist
pqaudit . --ci

# Show all findings including low-confidence comment matches
pqaudit . --min-confidence 0

# Show every occurrence instead of collapsing per file
pqaudit . --no-dedupe

# Skip dependency scanning
pqaudit . --no-deps

# Use custom rules
pqaudit . --rules ./my-rules.yaml

# Scan TLS/SSH endpoints for quantum-vulnerable crypto
pqaudit . --scan-endpoint api.example.com:443 --scan-endpoint git.example.com:22

# Scan endpoints only (no code scanning)
pqaudit --scan-endpoint example.com:443 --scan-endpoint example.com:22
```

### All options

| Flag | Description | Default |
|------|-------------|---------|
| `-f, --format <format>` | Output format: `text`, `json`, `cbom`, `sarif`, `html` | `text` |
| `-o, --output <file>` | Write output to file | stdout |
| `-s, --severity <level>` | Minimum severity: `critical`, `high`, `medium`, `low`, `safe` | `safe` |
| `--min-confidence <0-100>` | Filter findings below this confidence threshold | `50` |
| `--no-dedupe` | Show all occurrences instead of collapsing per file | dedupe on |
| `--no-deps` | Skip dependency scanning | scan deps |
| `--include <patterns...>` | Glob patterns to include | all source files |
| `--exclude <patterns...>` | Additional glob patterns to exclude | node_modules, dist, etc. |
| `--rules <path>` | Path to custom rules YAML file | built-in rules |
| `--scan-endpoint <endpoints...>` | TLS/SSH endpoints to probe (`host:port`) | none |
| `--network-timeout <ms>` | Network connection timeout | `5000` |
| `--policy <file\|preset>` | Policy YAML, or a built-in preset: `cnsa-2.0`, `nist-ir-8547`, `eu-pqc-roadmap` | none |
| `--list-policies` | List built-in policy presets | |
| `--sbom <file>` | Enrich an existing CycloneDX/SPDX SBOM with findings | none |
| `--ci` | Exit code 1 if critical or high findings exist, 2 if a policy blocks | off |

### Compliance presets

```bash
pqaudit . --policy cnsa-2.0 --ci        # NSA CNSA 2.0 (blocks from 2027-01-01)
pqaudit . --policy nist-ir-8547 --ci    # NIST IR 8547 (deprecated 2030, disallowed 2035)
pqaudit . --policy eu-pqc-roadmap --ci  # EU PQC roadmap (high-risk by end-2030)
```

Presets live in [`policies/`](policies/). Each one warns today and escalates to `block` on its deadline (`block_after`). Copy one and edit it to match your organization's dates. Set `include_safe: true` on a policy to check quantum-resistant findings too. CNSA 2.0 uses this to reject SHA-256 and to ask for review of ML-KEM-768 vs. ML-KEM-1024.

### Suppressing findings

```js
const etag = createHash("md5");            // pqaudit-ignore MD5_USAGE -- cache key only
// pqaudit-ignore-next-line DES_3DES -- legacy HSM interop, tracked in SEC-142
const c = createCipheriv("des-ede3-cbc", key, iv);
```

Leave out the rule IDs to suppress every rule on that line. Text after `--` is a free-form reason.

## Example output

```
  pqaudit — Post-Quantum Cryptography Readiness Scanner
  Scanned: ./my-project

  NOT PQC READY — Quantum-vulnerable cryptography detected

  Files scanned: 65  |  Findings: 12
  Critical: 7  High: 2  Medium: 1  Low: 0  Safe: 2

  --- CRITICAL (7) ---

  [!!] Ed25519 — Ed25519 signatures — vulnerable to Shor's algorithm (14 occurrences)
      src/crypto/signing.ts:14
      > import { sign, verify } from "@noble/ed25519";
      Fix: ML-DSA-65 (FIPS 204) or hybrid Ed25519+ML-DSA-65
      Confidence: 98% | Effort: moderate | Via: ast

  [!!] RSA — RSA signature — vulnerable to quantum factoring (3 occurrences)
      src/auth/jwt.ts:42
      > jwt.sign(payload, key, { algorithm: "RS256" });
      Fix: ML-DSA-65 (FIPS 204)
      Confidence: 96% | Effort: complex | Via: ast

  [!!] ECDSA — Certificate uses ECDSA 256-bit key — vulnerable to Shor's algorithm
      tls://api.example.com:443
      > ECDSA 256-bit key, TLSv1.3
      Fix: Post-quantum certificate algorithms when available
      Confidence: 100% | Effort: complex | Via: network
  ...
```

## What it detects

### Critical (quantum-vulnerable — must migrate)

| Algorithm | Threat | Replacement |
|-----------|--------|-------------|
| RSA (any key size) | Shor's algorithm | ML-KEM-768 / ML-DSA-65 |
| ECDSA / Ed25519 | Shor's on elliptic curves | ML-DSA-65 (FIPS 204) |
| ECDH / X25519 / DH | Shor's on key exchange | ML-KEM-768 (FIPS 203) / X25519MLKEM768 |
| DSA | Shor's algorithm | ML-DSA-65 (FIPS 204) |
| X.509 certificates & PEM keys (RSA/EC/Ed25519) | Decoded key type, size and expiry; flags certs valid past NIST's 2030/2035 deadlines | ML-DSA / composite certificates |
| Cloud KMS / Terraform key specs (`RSA_2048`, `ECC_NIST_P256`, `tls_private_key`) | Shor's algorithm | ML-DSA / ML-KEM key specs |

### High (weakened by quantum or outdated protocols)

| Algorithm | Threat | Replacement |
|-----------|--------|-------------|
| AES-128 | Grover reduces to 64-bit | AES-256 |
| TLS 1.0/1.1, SSLv3 | Deprecated protocols | TLS 1.3 |
| SSH server (network) that offers no PQ key exchange, or whose offer couldn't be read | DH/ECDH key exchange | mlkem768x25519-sha256 |

### Low (review)

| Finding | Why |
|---------|-----|
| Pre-standard Kyber / Dilithium / SPHINCS+, `X25519Kyber768Draft00` | Round-3 variants are not interoperable with FIPS 203/204/205. Browsers and servers dropped the draft Kyber codepoint |
| ML-KEM-512, ML-DSA-44 | Smallest parameter sets. They aren't broken, but after the Nov 2026 structured-lattice results the CIRG review recommends the highest security level each application supports. CNSA 2.0 requires ML-KEM-1024 and ML-DSA-87 |
| Classic McEliece | BSI advises against new deployments (Sep 2026) after cryptanalytic progress. Keep existing use hybrid-only |
| Classical group listed *after* a hybrid PQ group (`X25519MLKEM768:X25519`) | Interoperability fallback, which is the recommended migration posture. Remove it once all peers support PQ |

### Safe (already quantum-resistant)

ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), hybrid key exchange (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, mlkem768x25519-sha256, sntrup761x25519-sha512), composite ML-DSA, FN-DSA (draft FIPS 206), HQC, LMS/XMSS, FrodoKEM, sntrup761, AES-256, ChaCha20-Poly1305, SHA-256, SHA-384/512, SHA-3

When matches overlap on a line, the most specific one wins. `RSA-SHA256` is an RSA signature, not a "safe SHA-256", and `X25519MLKEM768` is a hybrid PQ group, not vulnerable X25519.

## Output formats

### CycloneDX CBOM

Generates a [Cryptographic Bill of Materials](https://cyclonedx.org/capabilities/cbom/) conforming to CycloneDX 1.6. Each cryptographic finding becomes a `crypto-asset` component with `cryptoProperties`, NIST quantum security levels, and evidence locations.

```bash
pqaudit . --format cbom --output cbom.json
```

### SARIF (GitHub Code Scanning)

Generates SARIF 2.1.0 output compatible with GitHub's code scanning. Upload via `github/codeql-action/upload-sarif`.

```bash
pqaudit . --format sarif --output results.sarif
```

### HTML report

Self-contained HTML file with a visual dashboard — severity breakdown, PQC readiness score, and findings table. No external dependencies, works offline.

```bash
pqaudit . --format html --output report.html
```

## GitHub Action

```yaml
name: PQC Audit
on: [push, pull_request]
jobs:
  pqaudit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "24"
      - run: npx pqaudit . --format sarif --output pqaudit.sarif --ci
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: pqaudit.sarif
          category: pqaudit
```

## Dependency scanning

pqaudit checks manifest files for known cryptographic libraries across five ecosystems:

| Ecosystem | Manifest files | Example packages |
|-----------|---------------|-----------------|
| **npm** | `package.json` | `@noble/ed25519`, `node-rsa`, `jsonwebtoken`, `ethers` |
| **Rust** | `Cargo.toml` | `ed25519-dalek`, `rsa`, `ring`, `p256`, `pqcrypto` |
| **Go** | `go.mod` | `golang.org/x/crypto`, `cloudflare/circl` |
| **Python** | `requirements.txt`, `pyproject.toml` | `cryptography`, `pycryptodome`, `paramiko` |
| **Java** | `build.gradle`, `pom.xml` | BouncyCastle, Google Tink |

PQC-safe libraries (`@noble/post-quantum`, `pqcrypto`, `cloudflare/circl`) are flagged as **safe** for inventory tracking.

## Custom rules

Rules are defined in YAML:

```yaml
- id: MY_CUSTOM_RULE
  description: "Custom quantum-vulnerable pattern"
  severity: critical
  category: signature
  algorithm: MyAlgo
  replacement: ML-DSA-65
  effort: complex
  languages: ["javascript", "typescript"]
  patterns:
    - "myVulnerableFunction\\("
    - "import.*myVulnerableLib"
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full rule schema and how to submit new rules.

## Protocol and config detection

pqaudit scans configuration files for quantum-vulnerable crypto settings:

- **SSH**: RSA/ECDSA key types, DH/ECDH key exchange in `sshd_config`/`ssh_config`
- **TLS**: deprecated protocols (1.0/1.1/SSLv3) and vulnerable cipher suites in nginx/apache/haproxy configs
- **Kubernetes**: TLS secrets and cert-manager RSA private keys
- **Docker**: crypto library installs in Dockerfiles

Extensionless config files (`Dockerfile`, `sshd_config`, `ssh_config`) are automatically detected and scanned.

## Network scanning

Probe live TLS and SSH endpoints for quantum-vulnerable crypto configurations:

```bash
pqaudit --scan-endpoint api.example.com:443 --scan-endpoint git.example.com:22
```

**TLS endpoints** (any port, or specify `tls://host:port`):
- Negotiated protocol version (TLS 1.2 vs 1.3)
- Cipher suite key exchange (RSA static, ECDHE — both quantum-vulnerable)
- Negotiated TLS 1.3 key-exchange group: hybrid `X25519MLKEM768` vs. classical X25519/P-256
- Certificate public key algorithm, size and expiry (RSA, ECDSA, Ed25519, ML-DSA)

**SSH endpoints** (port 22 auto-detected, or specify `ssh://host:port`):
- Reads the server's algorithm offer (`SSH_MSG_KEXINIT`). The server sends it in the clear right after the version exchange, so no login or key exchange takes place
- Post-quantum key exchange (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`) is reported as safe. Classical methods offered alongside it for older clients are listed as low-severity fallbacks, and a server offering only classical methods is critical
- Host key algorithms (Ed25519, ECDSA, RSA): quantum-vulnerable, critical
- Classically weak legacy algorithms still offered (`diffie-hellman-group1-sha1`, `ssh-dss`, `ssh-rsa`, 3DES, `hmac-md5`, …) are reported as medium

In SSH the client's preference order decides which key exchange is used, so the server only has to *offer* a post-quantum method. Clients need OpenSSH ≥ 9.9 to pick ML-KEM. Some systems' bundled ssh configs (for example macOS's `/etc/ssh/crypto.conf`) push classical `ecdh-sha2-nistp256` ahead of it, so check your clients too: `ssh -G host | grep kexalgorithms`.

Network findings have 100% confidence (observed facts, not pattern matches) and appear alongside code findings in all output formats.

## Detection methods

pqaudit uses four detection methods:

- **L0 (regex)**: Pattern matching across all supported languages and config files
- **L1 (AST)**: Tree-sitter parsing for JS/TS — detects actual imports, function calls, API usage (0.95-0.98 confidence)
- **Dependency**: Manifest file scanning across npm, Cargo, Go, pip, and Gradle/Maven
- **Certificate**: Decodes X.509 certificates (PEM and DER) and SPKI/PKCS#8 keys for key type, size and expiry. ML-DSA/ML-KEM/SLH-DSA keys are recognized by OID even where the local OpenSSL predates 3.5
- **Network**: Live TLS/SSH endpoint probing for cipher suites, the negotiated TLS 1.3 key-exchange group, and certificate algorithms (100% confidence). The probe offers X25519MLKEM768 when Node is linked against OpenSSL ≥ 3.5 (Node 24+). TLS 1.3 with plain X25519 is reported as quantum-vulnerable (harvest now, decrypt later). Use Node 24+ for network scans: Node 22 can negotiate the hybrid group, but it can't report the group's name, so the result is shown as unconfirmed

Planned:

- **L2**: Data flow / taint analysis for tracing cryptographic data through call chains

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on submitting rules, bug fixes, and new features.

## References

- [NIST FIPS 203 — ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST FIPS 205 — SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final)
- [NIST IR 8547 — Transition to PQC Standards](https://csrc.nist.gov/pubs/ir/8547)
- [Joint statement on post-quantum cryptography (Dec 2026)](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography)
- [CISA/NSA/ONCD joint statement (Dec 2026)](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)
- [Cloudflare — Project Quantum Leap (Dec 2026)](https://blog.cloudflare.com/project-quantum-leap)
- [EU Quantum Act](https://digital-strategy.ec.europa.eu/en/policies/quantum-act)
- [CIRG — Initial assessment of Anthropic's lattice findings (Nov 2026)](https://cirg.org/statements/1/)
- [BSI — Notes on recent developments concerning Classic McEliece (Sep 2026)](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/Notes_Classic_McEliece.html)
- [EU Coordinated Implementation Roadmap for PQC](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography)
- [OpenSSH post-quantum cryptography](https://www.openssh.com/pq.html)
- [NSA CNSA 2.0 Timeline](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF)
- [CycloneDX CBOM Specification](https://cyclonedx.org/capabilities/cbom/)
- [Google PQC Migration Timeline (March 2026)](https://blog.google/innovation-and-ai/technology/safety-security/cryptography-migration-timeline/)
- [Google Quantum Vulnerability Research (March 2026)](https://research.google/blog/safeguarding-cryptocurrency-by-disclosing-quantum-vulnerabilities-responsibly/)

## License

MIT
