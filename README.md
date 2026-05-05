# merk-totp

TOTP (RFC 6238) + recovery codes with AES-256-GCM secret encryption at rest. Master secret is caller-supplied (typically derived from a KMS key or a JWT signing secret).

```rust
use merk_totp::{generate_secret, encrypt_secret, otpauth_url, verify_code};

let secret = generate_secret();
let stored = encrypt_secret(&secret, master_key).unwrap();
let qr_url = otpauth_url(&secret, "Musanif", "user@example.com").unwrap();
// ... user scans, enters code
assert!(verify_code(&secret, "123456").unwrap_or(false));
```

±1 step skew tolerance matches Google Authenticator. Recovery codes are 10× `XXXXX-XXXXX` strings hashed with Argon2id.

## License

CC0-1.0
