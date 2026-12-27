# Contributing to KeychainPGP

Thank you for your interest in contributing to KeychainPGP!

## Getting Started

1. Fork the repository
2. Clone your fork: `git clone https://github.com/YOUR_USERNAME/keychainpgp.git`
3. Create a branch: `git checkout -b feature/your-feature`
4. Make your changes
5. Run the checks: `./scripts/check.sh all` (needs `cargo-audit` and the `wasm32-unknown-unknown` target)
6. Commit with [Conventional Commits](https://www.conventionalcommits.org/): `git commit -m "feat: add feature"`
7. Push and open a pull request

## Development Setup

### Prerequisites

- Rust, version pinned in `rust-toolchain.toml` (via [rustup](https://rustup.rs/))
- Node.js 22+ and npm
- Platform-specific Tauri dependencies

### Git Hooks

Set up the shared hooks with `./scripts/install-hooks.sh` (or `git config core.hooksPath .githooks`):

- **pre-commit** runs `cargo fmt`, `clippy`, and `prettier`, and stages the fixes.
- **pre-push** runs `./scripts/check.sh frontend rust`.

### Frontend Dependencies

```bash
cd crates/keychainpgp-ui/frontend && npm install
```

### Build & Test

`scripts/check.sh` runs the same commands as CI. Pass one or more groups, or `all`:

```bash
./scripts/check.sh frontend rust   # what the pre-push hook runs
./scripts/check.sh wasm audit      # needs the wasm32-unknown-unknown target and cargo-audit
./scripts/check.sh all
```

Maintainers with access to The Forge can also run the full set on macOS before opening a pull request. Push the branch, then run `./scripts/forge-check.sh`; the result appears on the commit as the `forge/macos` status. The VM host comes from `git config forge.host <ssh-host>`, and `--local` runs the same checks on your own Mac. Only check branches you trust there, because the VM runs their build scripts.

### Formatting

All formatting (Rust via `rustfmt`, frontend via Prettier) is applied **automatically** on every commit by the pre-commit hook. No manual step needed.

To format manually:

```bash
cargo fmt --all                   # Rust
cd crates/keychainpgp-ui/frontend
npm run format                    # Frontend
```

## Pull Request Requirements

- All CI checks must pass. Pull requests run on Linux: formatting, clippy, tests, the frontend, the WASM check, and `cargo audit`
- At least one maintainer review
- Sign-off on the Developer Certificate of Origin (DCO)
- Commit messages follow Conventional Commits format

Windows and macOS are tested when a release is prepared. To run them earlier, start the **Checks** workflow manually.

## Releasing

1. On `main`, rehearse with `gh workflow run release.yml --ref main`. The rehearsal builds every artifact and runs the checks on Linux, Windows and macOS without publishing.
2. When the rehearsal passes, run `./scripts/bump-version.sh <version>`. It tags the commit and pushes the tag.
3. The release workflow runs the same checks again on the tag and publishes the GitHub release only if they pass.

If a check fails after tagging, the tag stays without a release. Fix the problem and release a new version.

## Adding Dependencies

New crate dependencies require justification in the PR description:
- Why is this dependency needed?
- What alternatives were considered?
- Is the crate well-maintained and audited?
- Does its license comply with MIT/Apache-2.0?

## Internationalization (i18n)

The frontend supports 20 locales via [Paraglide](https://inlang.com/m/gerre34r/library-inlang-paraglideJs). When adding new UI strings:

- **Only add your keys to `messages/en.json`** — you don't need to touch the other 19 locale files.
- A pre-build script (`scripts/sync-translations.js`) automatically copies missing keys from `en.json` into all other locales as fallback.
- Proper translations are handled separately by maintainers after merge.
- Use the `m.your_key()` pattern in Svelte components (see existing code for examples).

## Security

- No `unsafe` blocks without a `// SAFETY:` comment and second reviewer approval
- All sensitive data must use `zeroize`/`secrecy` types
- No logging of private keys, passphrases, or plaintext at any log level
- Run `cargo audit` before submitting PRs that change dependencies

## Code of Conduct

This project follows the [Contributor Covenant v2.1](CODE_OF_CONDUCT.md).
