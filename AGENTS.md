# AGENTS.md

Agent guide for `oakwood-commons/oauth-helpers`, a zero-dependency Go library (`package oauth`) providing shared OAuth 2.0 utilities for `scafctl` auth handler plugins and the `scafctl` host.

## Commands

Repository tasks live in root `actions.yaml`. Run them with `scafctl run action <name>`:

~~~bash
scafctl run action build         # Compile all packages (go build ./...)
scafctl run action test          # Run unit and integration tests with -race and -shuffle=on
scafctl run action test-cover    # Run tests with atomic coverage into cover/cover.out
scafctl run action cover-report  # Print function-level coverage summary from cover/cover.out
scafctl run action cover-html    # Generate HTML coverage report at cover/coverage.html
scafctl run action format-check  # Fail if any Go file needs gofmt -s
scafctl run action vet           # Run go vet ./...
scafctl run action lint          # Run golangci-lint run ./...
scafctl run action lint-fix      # Run golangci-lint run --fix ./...
scafctl run action vulncheck     # Run govulncheck ./...
scafctl run action mod-tidy      # Run go mod tidy
scafctl run action bench         # Run benchmarks with memory allocation stats
scafctl run action clean         # Remove dist/, cover/, coverage.out
scafctl run action ci            # Full local gate: format-check, lint, test, build
~~~

Validate `actions.yaml` after editing:

~~~bash
scafctl validate -f actions.yaml
~~~

## Package Layout

- `doc.go`: Package `oauth` overview and design rationale.
- `pkce.go`: RFC 7636 S256 PKCE code verifier and challenge generation (`GenerateCodeVerifier`, `GenerateCodeChallenge`).
- `device.go`: Generic RFC 8628 device-authorization token poller (`PollDeviceToken`, `DevicePollConfig`, `DevicePollError`, `ErrDeviceCodeExpired`, `ErrDeviceAccessDenied`) with post-response wait spacing, `slow_down` backoff, and sanitized error reporting.
- `browser.go`: Cross-platform browser launcher (`OpenBrowser`, `OpenBrowserWithPreference`, `WithWarningHandler`) supporting `$BROWSER`, explicit browser preferences, system-default fallback, strict URL validation, and detached child processes.
- `callback.go`: Loopback HTTP callback servers (`StartCallbackServer`, `StartImplicitCallbackServer`) with constant-time CSRF state validation, CORS origin checks, and control-character sanitization.
- `completion.go`: Custom callback HTML pages (`WithCallbackPages`), built-in dark fallback cards, strict Content-Security-Policy headers, and deferred completion (`WithDeferredCompletion`, `Complete`, `Shutdown`).
- `*_test.go`, `*_benchmark_test.go`: Unit tests and benchmarks for all components.
- `tests/integration/oauth_integration_test.go`: End-to-end loopback OAuth callback and deferred completion integration tests.
- `actions.yaml`: Root `scafctl` Solution defining local and CI tasks.
- `.github/workflows/ci.yaml`: Calls `oakwood-commons/.github/.github/workflows/go-ci.yml@v1` (`CI / DCO`, `CI / Lint`, `CI / Test`).

## Key Invariants

- **Zero external runtime dependencies**: Non-test Go files must depend exclusively on the Go standard library (`testify` is permitted in `*_test.go` only).
- **Callback server & HTML security**: Bind callback listeners strictly to loopback addresses, validate OAuth `state` first using `crypto/subtle.ConstantTimeCompare`, enforce strict `Content-Security-Policy` headers, sanitize control characters, and never render a success page when post-callback token exchange fails under `WithDeferredCompletion`.
- **Browser launch safety**: Accept only validated `http://` and `https://` URLs with no whitespace or control characters, never invoke a shell (`sh -c` or `cmd.exe /c`), prevent argument/flag injection, and detach launched browser processes from the request context.
- **Formatting, lint, and vulnerability hygiene**: Keep all Go code `gofmt -s` clean, pass `golangci-lint` (`.golangci.yml`), `go mod tidy` with zero diff, and `govulncheck ./...` with zero reachable vulnerabilities.
- **Testing**: Write table-driven tests using `testify`, keep tests `-race`-clean, and maintain 70%+ patch coverage on new or changed code.

## Commits and PRs

- Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/).
- Every commit must include both DCO sign-off (`-s`) and a cryptographic signature (`-S`): `git commit -s -S`.
- Keep all code, comments, docs, and examples strictly public open-source content.
- Required pull request checks are `CI / DCO`, `CI / Lint`, and `CI / Test`.
- Follow `REVIEW.md` for code review criteria.
