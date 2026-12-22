# Contributing to mcplint

## Prerequisites

- Go 1.24+
- `golangci-lint` v2
- `pre-commit` (optional, recommended)

Install local git hooks:

```bash
pre-commit install
```

## Development Commands

```bash
make test   # go test -race -v ./...
make lint   # go vet ./... && golangci-lint run
make build  # build ./mcplint binary
make fmt    # gofmt -s -w .
```

## Adding a New Rule

1. Create `internal/rules/mcpXXX.go` implementing the `Rule` interface (`ID`, `Description`, `DefaultSeverity`, `Check`).
2. Register the rule in `All()` inside `internal/rules/rules.go`.
3. Add table-driven unit tests in `internal/rules/mcpXXX_test.go` covering both flagged and allowed cases.
4. Update the rules table in `README.md`.

## Pull Requests

- Keep each PR focused on a single topic and small enough to review easily.
- Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `chore:`, `ci:`, `test:`).
- Make sure `make test` and `make lint` pass before opening a PR.
- For security issues, follow [SECURITY.md](SECURITY.md) instead of opening a public issue or PR.
