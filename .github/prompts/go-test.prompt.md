---
description: "Run Go tests with race detection, check coverage, and diagnose failures."
agent: "go-fixer"
---
Run the Go test suite and report results:

1. Run `scafctl run action test` -- report any failures
2. Run `scafctl run action test-cover` -- generate coverage profile at `cover/cover.out`
3. Run `scafctl run action cover-report` -- report function and total coverage
4. If failures exist, diagnose root cause and suggest fixes
5. Identify packages with coverage below 90%

Focus on recently changed packages first. Use `git diff --name-only -- '*.go'` to identify them.
