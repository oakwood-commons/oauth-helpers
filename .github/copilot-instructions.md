# oauth-helpers - AI Agent Instructions

<!-- copilot-review:start -->
For pull request code review, follow the review contract in [`REVIEW.md`](../REVIEW.md) at the repo root. It is the single source of truth; do not duplicate it here.
<!-- copilot-review:end -->

## Overview

Go library providing shared OAuth 2.0 utilities: PKCE code generation, RFC 8628 device-authorization token polling, browser launching, and local callback servers for authorization code and implicit grant flows. See [`AGENTS.md`](../AGENTS.md) for package layout and invariants.

## Key Patterns

- **PKCE**: Use `GenerateCodeVerifier()` and `GenerateCodeChallenge(verifier)` for RFC 7636 compliance
- **Device flow polling**: Use `PollDeviceToken()` with `DevicePollConfig` and `DevicePollError` for RFC 8628 token polling with post-response spacing and `slow_down` handling
- **Callback servers**: `StartCallbackServer()` for authorization code flow, `StartImplicitCallbackServer()` for implicit grant flow
- **Browser**: `OpenBrowser()` and `OpenBrowserWithPreference()` launch validated `http`/`https` URLs with configurable browser selection (`$BROWSER`, `WithWarningHandler`) and detached process lifecycle
- **Stdlib only**: This module has zero non-test dependencies to minimize transitive overhead

## Conventions

- **Commits**: Use [conventional commits](https://www.conventionalcommits.org/en/v1.0.0/)
- **Signing**: All commits must be GPG/SSH signed (`-S`) and include DCO sign-off (`-s`)
- **Errors**: Return errors with `fmt.Errorf("context: %w", err)`, don't panic
- **Testing**: Use `testify/assert` and `testify/require` for assertions, table-driven tests where appropriate

## Build & Test Commands

~~~bash
scafctl run action build         # Compile all packages
scafctl run action test          # Run tests with -race
scafctl run action test-cover    # Run tests with coverage into cover/cover.out
scafctl run action cover-html    # Generate HTML coverage report at cover/coverage.html
scafctl run action format-check  # Verify gofmt -s formatting
scafctl run action lint          # Run golangci-lint
scafctl run action lint-fix      # Run golangci-lint with auto-fix
scafctl run action bench         # Run benchmarks
scafctl run action vulncheck     # Run govulncheck
scafctl run action ci            # Full local CI pipeline
~~~

## Critical Rules

- **Stdlib only**: This is a dependency-free library (test deps excluded). Never add runtime dependencies
- **Security**: All callback servers bind only to loopback addresses. `OpenBrowser` and `OpenBrowserWithPreference` only accept `http`/`https` URLs
- **After any change**: Run `scafctl run action test` (or `scafctl run action ci`) to ensure everything passes
- **Test coverage**: Every new or changed file must have tests. Target 70%+ patch coverage
- **Git safety**: Never run `git commit`, `git push`, or `git commit --amend` unless the user explicitly asks

## Security Scanning

~~~bash
scafctl run action vulncheck
~~~

## Additional Conventions

Go coding conventions (error handling, testing patterns) are in `.github/instructions/*.instructions.md` files -- they load automatically when editing relevant files.
