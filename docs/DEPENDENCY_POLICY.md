# Dependency Policy

Every dependency must be:

1. **Pinned** to an exact version.
2. **Reviewed** before adoption — maintenance, license, tests.
3. **Justified** in this file.
4. **Audited** for Android build compatibility.

## Approved (Phase 0)

| Name | Version | Purpose | License |
|---|---|---|---|
| flutter | stable | UI framework | BSD-3-Clause |
| flutter_lints | 4.0.0 | Lint rules | BSD-3-Clause |

## Planned (not yet added)

| Name | Purpose | Phase | Locked |
|---|---|---|---|
| flutter_riverpod | State | 6 | TBD |
| go_router | Navigation | 6 | TBD |
| flutter_rust_bridge | FFI | 1 | 2.x |
| vodozemac | E2EE | 4 | TBD |
| iroh | P2P | 3 | TBD |
| rusqlite | SQLite | 2 | TBD |
| flutter_secure_storage | Keystore | 2 | TBD |

## Rules

- No unpinned transitive deps.
- No abandoned packages (12+ months no commits).
- No duplicate functionality.
- No package with unknown license.
