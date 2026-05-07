# Known strong PRNG / key generation identifiers
STRONG_PRNG_KEYWORDS = [
    "cryptographically secure",
    "csprng",
    "random_bytes",
    "urandom",
    "getrandom",
    "randombytes",
    "crypto.randomBytes",
    "SecureRandom",
    "openssl rand",
    "bcrypt",
    "scrypt",
    "argon2",
    "pbkdf2",
    "os.urandom",
    "secrets.token",
    "hardware rng",
    "hwrng",
    "trng",
]

# Password randomness indicators — patterns that suggest NON-random generation
SEQUENTIAL_PASSWORD_PATTERNS: list[tuple] = [
    (r"^(.)\1{3,}$", "Repeated character pattern"),
    (r"(?i)^password\d*$", "Common 'password' base word"),
    (r"^(?:12345|qwerty|abcdef)", "Keyboard/sequential pattern"),
    (r"^admin\d*$", "Admin-based password"),
    (r"^[0-9]{4,8}$", "Numeric-only PIN (low entropy)"),
]

# Anti-rollback indicators
ANTI_ROLLBACK_KEYWORDS = [
    "anti-rollback",
    "rollback protection",
    "version counter",
    "monotonic counter",
    "anti_rollback",
    "rollback_counter",
    "efuse counter",
    "fuse bits",
    "downgrade prevention",
    "secure boot",
    "version check",
    "minimum version",
    "nvram counter",
    "replay protection",
]

# Digital signature / firmware integrity keywords
SIGNATURE_VERIFY_KEYWORDS = [
    "digital signature",
    "verify signature",
    "signature verification",
    "rsa verify",
    "ecdsa verify",
    "pkcs7",
    "cms verify",
    "firmware signature",
    "image signature",
    "secure boot",
    "code signing",
    "ssl pinning",
    "certificate pinning",
    "public key",
    "x.509",
    "x509",
    "openssl verify",
    "mbedtls",
    "wolfssl",
    "trusted key",
]

# Accepted signature algorithms (NIST SP 800-131A)
STRONG_SIGNATURE_KEYWORDS = [
    "rsa-4096",
    "rsa4096",
    "ecdsa",
    "ed25519",
    "rsa-2048",
    "rsa2048",
    "rsa-3072",
    "rsa3072",
    "sha256withrsa",
    "sha384withrsa",
    "sha512withrsa",
    "rsassa-pkcs1-v1_5",
    "rsassa-pss",
    "pkcs#11",
    "pkcs11",
]

WEAK_CRYPTOGRAPHIC_ALGORITHM = [
    "md5",
    "sha1",
    "sha-1",
    "rsa-1024",
    "dsa-1024",
    "des",
    "rc4",
]

DEPRECATED_HASH_ALGORITHM = [
    "md5",
    "sha1",
    "sha-1",
    "unsalted",
    "plaintext",
    "plain",
]

# Tamper-resistant storage mechanisms
TAMPER_RESISTANT_KEYWORDS = [
    "rom",
    "efuse",
    "otp",
    "one-time programmable",
    "secure element",
    "tee",
    "trusted execution",
    "trustzone",
    "se050",
    "atecc",
    "tpm",
    "physically unclonable",
    "puf",
    "hsm",
    "hardware security module",
    "secure enclave",
    "keystore",
    "keyvault",
    "android keystore",
]

# Strong hash algorithms for stored credentials (NIST SP 800-131A)
STRONG_HASH_KEYWORDS = [
    "bcrypt",
    "scrypt",
    "argon2",
    "pbkdf2",
    "sha256",
    "sha-256",
    "sha384",
    "sha-384",
    "sha512",
    "sha-512",
    "sha3",
    "sha-3",
]

# Patterns that indicate personal data handling
PERSONAL_DATA_PATTERNS: list[tuple] = [
    (r"(?i)\bemail\b", "Email address handling"),
    (r"(?i)\bphone\b|\bmobile\b", "Phone number handling"),
    (r"(?i)\bgps\b|\blocation\b|\blatitude\b|\blongitude\b", "Location data handling"),
    (r"(?i)\bbiometric\b", "Biometric data handling"),
    (r"(?i)\bhealth\b|\bmedical\b", "Health data handling"),
    (r"(?i)\bcredit.?card\b", "Payment card data handling"),
    (r"(?i)\bpassport\b|\bnric\b|\bidentif", "Identity document handling"),
    (
        r"(?i)\bsend.*http\b|\bpost.*http\b|\bhttp.*post\b",
        "HTTP data transmission (may be unencrypted)",
    ),
]
