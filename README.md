# tokengate

**An in-process Rust request quota gate and heuristic PII scrubber.**

Zero runtime dependencies. No model-provider integration, network server, persistence layer, or tokenizer is bundled.

## What it does

- Per-user request-per-minute (RPM) and token-per-minute (TPM) limits
- Reservation flow: reserve an estimated token count, then commit actual usage or release the reservation
- Monotonic fixed 60-second windows; old user buckets are cleared when the window advances
- Bounded per-window user tracking: 100,000 distinct users by default, configurable with `Gate::with_max_tracked_users`; user IDs are limited to 256 UTF-8 bytes
- Heuristic redaction for common email addresses, phone-number formats, and Luhn-valid 13–19 digit card numbers
- No regex crate or other runtime dependency

## What it does not do

- It is not a token-bucket algorithm: quotas use fixed windows measured from the gate's creation time.
- It does not count tokens itself. The caller supplies estimates and actual usage from the provider's response.
- It is not a proxy, API gateway, distributed limiter, or persistent budget ledger.
- State is process-local. Multiple instances do not coordinate quotas.
- PII detection is heuristic, not a compliance-grade DLP system. It can miss unusual formats and may redact ordinary digit sequences that resemble phone numbers. Do not use it as the only protection for sensitive data.

A reservation committed after its 60-second window expires is charged to the current window's TPM usage so long-running requests are not silently omitted. Its RPM count remains attributed to the window in which it was reserved. If actual usage exceeds the reservation, the overage is recorded; subsequent reservations are denied once the TPM limit is reached.

## Quick start

```toml
[dependencies]
tokengate = { git = "https://github.com/vantacorehq/tokengate" }
```

```rust
use tokengate::{Gate, Limit};

let mut gate = Gate::new(Limit {
    rpm: 60,
    tpm: 100_000,
    max_tokens_per_request: 8_000,
});

let reservation = gate.reserve("tenant-42", 1_200)?;
/* call the model and read provider-reported usage */
gate.commit(reservation, 980);

let redacted = tokengate::scrub_pii("contact alice@example.com");
assert!(redacted.contains("[REDACTED_EMAIL]"));
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Validation

```sh
cargo fmt --all -- --check
cargo check --all-targets
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

## License

MIT
