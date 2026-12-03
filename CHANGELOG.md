# Changelog

## [0.6.0](https://github.com/PQCWorld/pqaudit/compare/v0.5.0...v0.6.0) (2026-12-03)


### Features

* flag smallest ML-KEM/ML-DSA parameter sets and Classic McEliece ([609ec8f](https://github.com/PQCWorld/pqaudit/commit/609ec8f0f87031e268dc0475c19781b1c4020035))
* flag smallest ML-KEM/ML-DSA parameter sets and Classic McEliece ([426b1f6](https://github.com/PQCWorld/pqaudit/commit/426b1f6b54fb0686deea1f35f526ab2846f01fb7))
* PQC 2026 detection update, certificate scanning and compliance presets ([f8907cf](https://github.com/PQCWorld/pqaudit/commit/f8907cf1d3f1dc49e57633d169edf06ba8d37120))
* read SSH KEXINIT to detect post-quantum key exchange support ([c23b778](https://github.com/PQCWorld/pqaudit/commit/c23b7781229ce3f1ab8f032d926b3b4fa2745f8e))
* read SSH KEXINIT to detect post-quantum key exchange support ([56f23a9](https://github.com/PQCWorld/pqaudit/commit/56f23a9a3052b19c45c057cc7d029375ed4c16fa))


### Bug Fixes

* classify generateKeyPairSync('ec') as ECDSA and createHash('sha384') as SHA-384 ([f8907cf](https://github.com/PQCWorld/pqaudit/commit/f8907cf1d3f1dc49e57633d169edf06ba8d37120))
* detect RSA-SHA256 and other RSA digest names as RSA signatures ([f8907cf](https://github.com/PQCWorld/pqaudit/commit/f8907cf1d3f1dc49e57633d169edf06ba8d37120)), closes [#13](https://github.com/PQCWorld/pqaudit/issues/13)
* Ed448 certificates and TLS 1.3 with classical key exchange are quantum-vulnerable ([f8907cf](https://github.com/PQCWorld/pqaudit/commit/f8907cf1d3f1dc49e57633d169edf06ba8d37120))
* policy algorithm matching uses token boundaries so SHA-3 no longer matches SHA-384 ([f8907cf](https://github.com/PQCWorld/pqaudit/commit/f8907cf1d3f1dc49e57633d169edf06ba8d37120))
* recognise PQ keys Node 22 decodes but cannot name; add live hybrid TLS test ([5d1144d](https://github.com/PQCWorld/pqaudit/commit/5d1144d973f2f746c74a2fb52c7338d3590866d2))
* report version from package.json instead of hardcoded 0.1.0 ([f8907cf](https://github.com/PQCWorld/pqaudit/commit/f8907cf1d3f1dc49e57633d169edf06ba8d37120))
* stop matching "des" inside words such as description and destroy ([f8907cf](https://github.com/PQCWorld/pqaudit/commit/f8907cf1d3f1dc49e57633d169edf06ba8d37120)), closes [#12](https://github.com/PQCWorld/pqaudit/issues/12)


### Documentation

* replace Why now with a dated PQC chronology ([11a737e](https://github.com/PQCWorld/pqaudit/commit/11a737e9ba2a2e6fa9a6cabfd9cc11c6e3283066))
* replace Why now with a dated PQC chronology ([18ea43b](https://github.com/PQCWorld/pqaudit/commit/18ea43b1def4a057e2410c64b24db583fa17dc66))

## [0.5.0](https://github.com/PQCWorld/pqaudit/compare/v0.4.0...v0.5.0) (2026-04-07)


### Features

* add network scanning for TLS/SSH endpoints ([6e5a4c4](https://github.com/PQCWorld/pqaudit/commit/6e5a4c4d2ca5e690742d6c5b3375a7d526ef6450))
* add SBOM enrichment and policy engine ([aaae003](https://github.com/PQCWorld/pqaudit/commit/aaae003b39bddde9e086d287fdd22d2173258ad2))


### Bug Fixes

* exclude all src from self-scan CI ([c975c8e](https://github.com/PQCWorld/pqaudit/commit/c975c8e171c5176ea00c92a60fb0c31dc6816def))

## [0.4.0](https://github.com/PQCWorld/pqaudit/compare/v0.3.0...v0.4.0) (2026-04-07)


### Features

* add AST-based scanning for JS/TS via tree-sitter ([8e7c638](https://github.com/PQCWorld/pqaudit/commit/8e7c638d0d7835e97423a92cc567f1d7003d2257))


### Bug Fixes

* exclude scanner source from self-scan CI ([ba104e4](https://github.com/PQCWorld/pqaudit/commit/ba104e45ee080529b1b8999a58390acda7cadb74))

## [0.3.0](https://github.com/PQCWorld/pqaudit/compare/v0.2.0...v0.3.0) (2026-04-06)


### Features

* add automated release pipeline with changelog generation ([52d6b97](https://github.com/PQCWorld/pqaudit/commit/52d6b970ee01865900c17fa665b88558ab7a4e86))
* add dependency scanners for Cargo, Go, pip, and Gradle/Maven ([a21b2db](https://github.com/PQCWorld/pqaudit/commit/a21b2dbba973b46a40821892f7c7d9d69f3465e7))
* add self-contained HTML report format ([03d3e7d](https://github.com/PQCWorld/pqaudit/commit/03d3e7dfe3b881b5725df996ddb9ab3d69a1e898))
