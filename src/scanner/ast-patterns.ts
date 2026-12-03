/** AST pattern definitions mapping code constructs to detection rule IDs */

export interface ImportPattern {
  type: "import";
  /** npm package names to match */
  packages: string[];
  /** Rule ID to emit */
  ruleId: string;
  confidence: number;
}

export interface CryptoCallPattern {
  type: "crypto-call";
  /** Method name, e.g. "createHash", "generateKeyPairSync" */
  methodName: string;
  /** Algorithm string arguments to match (case-insensitive). Empty = any call. */
  algorithmArgs: string[];
  /** How algorithmArgs are compared to the argument (default: "prefix") */
  match?: "prefix" | "contains";
  /** Rule ID to emit */
  ruleId: string;
  confidence: number;
}

export interface MethodCallPattern {
  type: "method-call";
  /** Object name, e.g. "jwt" */
  objectName: string;
  /** Method name, e.g. "sign" */
  methodName: string;
  /** Property in options object to check */
  optionProperty: string;
  /** Values of that property to match */
  optionValues: string[];
  /** Rule ID to emit */
  ruleId: string;
  confidence: number;
}

export type ASTPattern = ImportPattern | CryptoCallPattern | MethodCallPattern;

// --- Import patterns: detect crypto library imports/requires ---

export const IMPORT_PATTERNS: ImportPattern[] = [
  // Quantum-vulnerable
  { type: "import", packages: ["@noble/ed25519"], ruleId: "ED25519_USAGE", confidence: 0.98 },
  { type: "import", packages: ["@noble/secp256k1"], ruleId: "ECDSA_USAGE", confidence: 0.98 },
  { type: "import", packages: ["node-rsa"], ruleId: "RSA_KEY_GEN", confidence: 0.95 },
  { type: "import", packages: ["tweetnacl"], ruleId: "ED25519_USAGE", confidence: 0.95 },
  { type: "import", packages: ["elliptic"], ruleId: "ECDSA_USAGE", confidence: 0.95 },
  { type: "import", packages: ["jsonwebtoken"], ruleId: "RSA_SIGN", confidence: 0.90 },
  { type: "import", packages: ["jose"], ruleId: "RSA_SIGN", confidence: 0.90 },
  { type: "import", packages: ["@solana/web3.js"], ruleId: "ED25519_USAGE", confidence: 0.95 },
  { type: "import", packages: ["ethers"], ruleId: "ECDSA_USAGE", confidence: 0.95 },
  { type: "import", packages: ["web3"], ruleId: "ECDSA_USAGE", confidence: 0.95 },
  { type: "import", packages: ["libsodium-wrappers"], ruleId: "ED25519_USAGE", confidence: 0.90 },
  // PQC-safe
  { type: "import", packages: ["@noble/post-quantum"], ruleId: "ML_KEM", confidence: 0.98 },
];

// --- Crypto API call patterns: detect crypto.createHash("md5"), etc. ---

export const CRYPTO_CALL_PATTERNS: CryptoCallPattern[] = [
  // Hashes. Order matters: "sha3-" must not swallow "sha384".
  { type: "crypto-call", methodName: "createHash", algorithmArgs: ["md5"], ruleId: "MD5_USAGE", confidence: 0.95 },
  { type: "crypto-call", methodName: "createHash", algorithmArgs: ["sha1", "sha-1"], ruleId: "SHA1_USAGE", confidence: 0.95 },
  { type: "crypto-call", methodName: "createHash", algorithmArgs: ["sha256", "sha-256"], ruleId: "SHA256_SAFE", confidence: 0.95 },
  { type: "crypto-call", methodName: "createHash", algorithmArgs: ["sha384", "sha-384", "sha512", "sha-512"], ruleId: "SHA384_SHA512_SAFE", confidence: 0.95 },
  { type: "crypto-call", methodName: "createHash", algorithmArgs: ["sha3-", "shake"], ruleId: "SHA3_SAFE", confidence: 0.95 },

  // Symmetric ciphers
  { type: "crypto-call", methodName: "createCipheriv", algorithmArgs: ["aes-128-", "aes128", "id-aes128-"], ruleId: "AES_128", confidence: 0.95 },
  { type: "crypto-call", methodName: "createCipheriv", algorithmArgs: ["aes-256-", "aes256", "id-aes256-"], ruleId: "AES_256", confidence: 0.95 },
  { type: "crypto-call", methodName: "createCipheriv", algorithmArgs: ["chacha20-poly1305"], ruleId: "CHACHA20", confidence: 0.95 },
  { type: "crypto-call", methodName: "createCipheriv", algorithmArgs: ["des"], ruleId: "DES_3DES", confidence: 0.95 },

  // Key generation — the first argument is the key type
  ...(["generateKeyPair", "generateKeyPairSync"] as const).flatMap((methodName): CryptoCallPattern[] => [
    { type: "crypto-call", methodName, algorithmArgs: ["rsa"], ruleId: "RSA_KEY_GEN", confidence: 0.96 },
    { type: "crypto-call", methodName, algorithmArgs: ["ec"], ruleId: "ECDSA_USAGE", confidence: 0.96 },
    { type: "crypto-call", methodName, algorithmArgs: ["ed25519", "ed448"], ruleId: "ED25519_USAGE", confidence: 0.96 },
    { type: "crypto-call", methodName, algorithmArgs: ["x25519", "x448"], ruleId: "ECDH_KEY_EXCHANGE", confidence: 0.96 },
    { type: "crypto-call", methodName, algorithmArgs: ["dsa"], ruleId: "DSA_USAGE", confidence: 0.96 },
    { type: "crypto-call", methodName, algorithmArgs: ["dh"], ruleId: "DH_KEY_EXCHANGE", confidence: 0.96 },
    // Node 24.7+ (OpenSSL 3.5) post-quantum key types; smallest sets first
    { type: "crypto-call", methodName, algorithmArgs: ["ml-kem-512"], ruleId: "ML_KEM_512", confidence: 0.96 },
    { type: "crypto-call", methodName, algorithmArgs: ["ml-dsa-44"], ruleId: "ML_DSA_44", confidence: 0.96 },
    { type: "crypto-call", methodName, algorithmArgs: ["ml-kem"], ruleId: "ML_KEM", confidence: 0.96 },
    { type: "crypto-call", methodName, algorithmArgs: ["ml-dsa"], ruleId: "ML_DSA", confidence: 0.96 },
    { type: "crypto-call", methodName, algorithmArgs: ["slh-dsa"], ruleId: "SLH_DSA", confidence: 0.96 },
  ]),

  // Signatures: createSign("RSA-SHA256") is RSA, not a "safe" SHA-256 (issue #13).
  // A digest-only name ("SHA256") means the key decides — RSA, DSA or ECDSA,
  // all quantum-vulnerable — so the catch-all (no algorithmArgs) comes last.
  ...(["createSign", "createVerify"] as const).flatMap((methodName): CryptoCallPattern[] => [
    { type: "crypto-call", methodName, algorithmArgs: ["rsa"], match: "contains", ruleId: "RSA_SIGN", confidence: 0.96 },
    { type: "crypto-call", methodName, algorithmArgs: ["ecdsa"], match: "contains", ruleId: "ECDSA_USAGE", confidence: 0.96 },
    { type: "crypto-call", methodName, algorithmArgs: ["dsa"], match: "contains", ruleId: "DSA_USAGE", confidence: 0.96 },
    { type: "crypto-call", methodName, algorithmArgs: [], ruleId: "GENERIC_SIGNATURE", confidence: 0.9 },
  ]),

  // Key exchange / encryption
  { type: "crypto-call", methodName: "createECDH", algorithmArgs: [], ruleId: "ECDH_KEY_EXCHANGE", confidence: 0.96 },
  { type: "crypto-call", methodName: "createDiffieHellman", algorithmArgs: [], ruleId: "DH_KEY_EXCHANGE", confidence: 0.95 },
  { type: "crypto-call", methodName: "createDiffieHellmanGroup", algorithmArgs: [], ruleId: "DH_KEY_EXCHANGE", confidence: 0.95 },
  { type: "crypto-call", methodName: "getDiffieHellman", algorithmArgs: [], ruleId: "DH_KEY_EXCHANGE", confidence: 0.95 },
  { type: "crypto-call", methodName: "publicEncrypt", algorithmArgs: [], ruleId: "RSA_ENCRYPT", confidence: 0.95 },
  { type: "crypto-call", methodName: "privateDecrypt", algorithmArgs: [], ruleId: "RSA_ENCRYPT", confidence: 0.95 },
];

// --- Method call patterns: detect jwt.sign with algorithm options ---

export const METHOD_CALL_PATTERNS: MethodCallPattern[] = [
  { type: "method-call", objectName: "jwt", methodName: "sign", optionProperty: "algorithm", optionValues: ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"], ruleId: "RSA_SIGN", confidence: 0.96 },
  { type: "method-call", objectName: "jwt", methodName: "sign", optionProperty: "algorithm", optionValues: ["ES256", "ES384", "ES512"], ruleId: "ECDSA_USAGE", confidence: 0.96 },
  { type: "method-call", objectName: "jwt", methodName: "verify", optionProperty: "algorithms", optionValues: ["RS256", "RS384", "RS512"], ruleId: "RSA_SIGN", confidence: 0.96 },
  { type: "method-call", objectName: "jwt", methodName: "verify", optionProperty: "algorithms", optionValues: ["ES256", "ES384", "ES512"], ruleId: "ECDSA_USAGE", confidence: 0.96 },
];
