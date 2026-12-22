# Contributing to oauth-helpers

Thank you for your interest in contributing to oauth-helpers! This document provides guidelines and best practices for contributing.

## Code of Conduct

See our [Code of Conduct](CODE_OF_CONDUCT.md).

## Getting Started

### Developer Certificate of Origin (DCO) & Commit Signing

All commits must be:
1. **GPG/SSH signed** (`-S`) -- verifies commit author identity
2. **DCO signed-off** (`-s`) -- certifies you have the right to submit the contribution under the project's license per the [Developer Certificate of Origin](https://developercertificate.org/)

Sign commits with both `-s` and `-S`:

~~~bash
git commit -s -S -m "feat: add new feature"
~~~

### Prerequisites

- Go 1.27.5+ (matches the `go` directive in `go.mod`)
- [scafctl](https://github.com/oakwood-commons/scafctl)
- golangci-lint
- Git

### Setup

~~~bash
# Clone the repository
git clone https://github.com/oakwood-commons/oauth-helpers.git
cd oauth-helpers

# Download dependencies
go mod download

# Build and run tests via actions.yaml
scafctl run action build
scafctl run action test
scafctl run action lint
~~~

## Development Workflow

### 1. Create a Branch

~~~bash
git checkout -b feat/my-feature
# or
git checkout -b fix/my-bugfix
~~~

### 2. Make Changes

Follow the coding standards below.

### 3. Test and Format Your Changes

~~~bash
# Verify formatting (gofmt -s)
scafctl run action format-check

# Run all tests with race detection
scafctl run action test

# Run with coverage into cover/cover.out and generate HTML report
scafctl run action test-cover
scafctl run action cover-html
~~~

### 4. Lint Your Code

~~~bash
scafctl run action lint
scafctl run action lint-fix
~~~

Or run the full local CI pipeline (format-check, lint, test, and build) in one command:

~~~bash
scafctl run action ci
~~~

If you edit `actions.yaml`, validate it before committing:

~~~bash
scafctl validate -f actions.yaml
~~~

### 5. Commit with Conventional Commits

~~~bash
# Format: <type>(<scope>): <description>

git commit -s -S -m "feat(callback): add timeout configuration"
git commit -s -S -m "fix(pkce): handle edge case in verifier generation"
git commit -s -S -m "docs: update README with usage examples"
git commit -s -S -m "test(browser): add URL validation tests"
~~~

**Types:**
- `feat`: New feature
- `fix`: Bug fix
- `docs`: Documentation
- `test`: Tests
- `refactor`: Code refactoring
- `perf`: Performance improvement
- `ci`: CI and workflow configuration
- `chore`: Maintenance tasks

### 6. Push and Create PR

~~~bash
git push origin feat/my-feature
~~~

Then create a Pull Request on GitHub (required CI checks: `CI / DCO`, `CI / Lint`, `CI / Test`).

## Coding Standards

### Error Handling

~~~go
// Good: Wrap errors with context
if err != nil {
    return fmt.Errorf("failed to start callback server: %w", err)
}

// Good: Use sentinel errors
var ErrNotFound = errors.New("resource not found")
~~~

### Testing

Use testify for assertions:

~~~go
func TestMyFunction(t *testing.T) {
    // Arrange
    input := "test"

    // Act
    result, err := MyFunction(input)

    // Assert
    require.NoError(t, err)
    assert.Equal(t, "expected", result)
}
~~~

Use table-driven tests where appropriate:

~~~go
func TestMyFunction_Cases(t *testing.T) {
    tests := []struct {
        name     string
        input    string
        expected string
        wantErr  bool
    }{
        {"empty input", "", "", true},
        {"valid input", "test", "result", false},
    }

    for _, tt := range tests {
        t.Run(tt.name, func(t *testing.T) {
            result, err := MyFunction(tt.input)
            if tt.wantErr {
                assert.Error(t, err)
                return
            }
            require.NoError(t, err)
            assert.Equal(t, tt.expected, result)
        })
    }
}
~~~

## Breaking Changes

This project is pre-1.0, so breaking changes are allowed. When making them:

1. Document in commit message: `feat!: remove deprecated API`
2. Update migration notes if needed
3. Ensure tests are updated

## Release Process

Releases are published as semver Git tags (`vX.Y.Z`) on `main`.

## Getting Help

- Open an issue for bugs or feature requests
- Check existing issues and discussions

## Recognition

Contributors are recognized in release notes and the GitHub contributors page.

Thank you for contributing!
