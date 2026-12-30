# Cross-Platform Rule Vectors (`tests/vectors/`)

Shared rule-matching, priority, boundary, and fallback contract test vectors verified against native platform implementations.

## Running

From the repository root:

```bash
# Validate vector schemas and cross-platform consistency (Python 3.9+)
python3 tests/vectors/check

# Run host-side macOS chain + iOS fallback contracts (macOS with Swift)
python3 tests/vectors/check --contracts

# Replay shared matching & priority vectors against Linux C and macOS Swift engines
python3 tests/vectors/check --contracts --replay linux macos
```

## Files

- `tests/vectors/check` — Python runner invoking `Linux/src/tests/shared_rules_test.c` and `MacOS/tests/logic/shared_rules_tests.swift` in temporary directories.
- `tests/vectors/rules.json` — Versioned priority and boundary rule vectors covering platform-specific wildcard deferral (`Windows`/`macOS` defer catch-all rules; `Linux`/`Android`/`iOS` use first-match).
- `tests/shared_rule_cases.json` — Shared match, priority, chain validation, and fallback cases consumed by `desktop-tauri` Rust tests, Linux C tests, macOS Swift tests, and iOS/Android unit tests.
