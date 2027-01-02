# mcplint

[![CI](https://github.com/antoninalewicka/mcplint/actions/workflows/ci.yml/badge.svg)](https://github.com/antoninalewicka/mcplint/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/antoninalewicka/mcplint.svg)](https://pkg.go.dev/github.com/antoninalewicka/mcplint)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Static security linter and `pre-commit` hook for MCP configuration files (`.mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`, `claude_desktop_config.json`).

Written in Go. Supports JSON and JSONC (comments and trailing commas), runs offline with no external services, and outputs plain text, JSON, or SARIF 2.1.0.

![mcplint demo](docs/demo.gif)

## What it catches

- Unpinned package runners (`npx`, `uvx`, `bunx`, `pnpm dlx`, `yarn dlx`, `pipx run`, `go run`, `deno run`) and Docker/Podman images (`:latest` or untagged)
- Hardcoded tokens, passwords, and API keys in `env`, `headers`, CLI `args`, and URLs
- Remote `http://` endpoints, vulnerable `mcp-remote` bridges, and cloud metadata addresses (`169.254.169.254`, `metadata.google.internal`)
- Overly broad filesystem paths (`/`, `~`, `$HOME`, `C:\`), dangerous container flags/mounts (`--privileged`, `docker.sock`), and wildcard network binds (`0.0.0.0`, `::`)
- Shell wrappers and inline code execution (`sh -c`, `node -e`, `python -c`), wildcard `autoApprove` (`["*"]`), and repo-local executable paths (`./scripts/...`)

## Install

Homebrew (macOS and Linux):

```bash
brew install antoninalewicka/tap/mcplint
```

Go:

```bash
go install github.com/antoninalewicka/mcplint/cmd/mcplint@latest
```

Or build from source:

```bash
git clone https://github.com/antoninalewicka/mcplint.git
cd mcplint
make build
```

## Quick Start

Scan the current repository automatically (finds `.mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`, `claude_desktop_config.json`, and `*.mcp.json`):

```bash
mcplint
```

Or lint specific files:

```bash
mcplint examples/insecure.mcp.json
```

Example output:

```text
examples/insecure.mcp.json:3  error    MCP001  [filesystem] server "filesystem" runs unpinned package "@modelcontextprotocol/server-filesystem" via npx
  hint: Pin an exact version (e.g. pkg@1.2.3, pkg==1.2.3, or module@v1.2.3) to prevent supply-chain drift
examples/insecure.mcp.json:3  error    MCP006  [filesystem] server "filesystem" exposes overly broad filesystem path "/"
  hint: Scope filesystem access to a dedicated project or workspace subdirectory
examples/insecure.mcp.json:11  error    MCP003  [github] server "github" has hardcoded secret in env.GITHUB_PERSONAL_ACCESS_TOKEN
  hint: Use an environment variable (${ENV_VAR}) or VS Code input (${input:secret-id}) instead of a literal value
examples/insecure.mcp.json:22  error    MCP005  [cloud-meta] server "cloud-meta" references cloud metadata endpoint "169.254.169.254" in url
  hint: Remove cloud metadata addresses to prevent SSRF and cloud credential theft
examples/insecure.mcp.json:32  error    MCP014  [remote-bridge] server "remote-bridge" pins vulnerable mcp-remote version "0.1.15" (CVE-2025-6514)
  hint: Upgrade mcp-remote to 0.1.16 or newer (e.g. mcp-remote@0.1.16)
examples/insecure.mcp.json:36  warning  MCP016  [local-dev] server "local-dev" uses wildcard "*" in autoApprove, bypassing tool confirmation
  hint: List specific read-only tool names explicitly instead of using wildcards in autoApprove

Found 20 issues (15 errors, 4 warnings, 1 info)
```

## Rules

See [docs/rules.md](docs/rules.md) for rationale and bad/good examples for each rule.

| Rule | Severity | Description |
| --- | --- | --- |
| [`MCP001`](docs/rules.md#mcp001) | `error` | Unpinned package runner (`npx`, `npm exec`, `uvx`, `uv tool run`, `bunx`, `bun x`, `pnpx`, `pnpm dlx`, `yarn dlx`, `pipx run`, `go run`, `deno run`, `dnx`) |
| [`MCP002`](docs/rules.md#mcp002) | `error` | Unpinned Docker/Podman image (`:latest` or missing tag/digest) |
| [`MCP003`](docs/rules.md#mcp003) | `error` | Hardcoded secret in `env`, `headers`, or CLI `args` (allows `${ENV}` and `${input:...}`) |
| [`MCP004`](docs/rules.md#mcp004) | `error` | Unencrypted `http://` URL for a remote MCP server (localhost allowed) |
| [`MCP005`](docs/rules.md#mcp005) | `error` | Cloud metadata endpoint reference (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`) |
| [`MCP006`](docs/rules.md#mcp006) | `error` | Overly broad filesystem path in server arguments (`/`, `~`, `$HOME`, `C:\`) |
| [`MCP007`](docs/rules.md#mcp007) | `error` | Dangerous execution flags (`--privileged`, `--allow-all`, Deno `-A`, `--no-sandbox`, `--dangerously-*`, `--disable-web-security`, `--ignore-certificate-errors`, `-v /:/...`) |
| [`MCP008`](docs/rules.md#mcp008) | `info` | Remote `https://` MCP server without static authentication headers |
| [`MCP009`](docs/rules.md#mcp009) | `warning` | Shell wrapper or inline code execution (`sh -c`, `cmd /c`, `npx -c`, `node -e`, `python -c`, `ruby -e`) |
| [`MCP010`](docs/rules.md#mcp010) | `error` | Dangerous environment variable (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `LD_PRELOAD`, `NODE_OPTIONS=--require`, hardcoded `HTTP_PROXY`/`HTTPS_PROXY`) |
| [`MCP011`](docs/rules.md#mcp011) | `error` | Hardcoded credentials in URL userinfo or query parameters (`user:pass@host`, `?api_key=...`) |
| [`MCP012`](docs/rules.md#mcp012) | `error` | Sensitive container mounts (`docker.sock`, `~/.ssh`, `~/.aws`) or disabled isolation (`--network=host`, `--cap-add=SYS_ADMIN`, `-u 0`) |
| [`MCP013`](docs/rules.md#mcp013) | `error` | Download-and-execute or obfuscated execution (`curl ... \| sh`, `base64 -d \| sh`, `powershell -EncodedCommand`) |
| [`MCP014`](docs/rules.md#mcp014) | `error` | Insecure `mcp-remote` (`--allow-http`, remote `http://` in args, or vulnerable `mcp-remote <= 0.1.15`) |
| [`MCP015`](docs/rules.md#mcp015) | `warning` | Wildcard network bind in args or env (`--host 0.0.0.0`, `--bind 0.0.0.0`, `--listen :PORT`, `HOST=0.0.0.0`) |
| [`MCP016`](docs/rules.md#mcp016) | `warning` | Wildcard `autoApprove` or `alwaysAllow` tool list (`["*"]`, `true`, `"write_*"`) |
| [`MCP017`](docs/rules.md#mcp017) | `warning` | Relative or repo-local executable path (`./scripts/...`, `../...`, `${workspaceFolder}/...`) |
| [`MCP018`](docs/rules.md#mcp018) | `warning` | VS Code `inputs[]` secret prompt missing `"password": true` |
| [`MCP019`](docs/rules.md#mcp019) | `info` | Legacy `"type": "sse"` transport (deprecated in favor of Streamable HTTP `"type": "http"`) |

## CLI Usage

```text
mcplint [flags] [file|dir ...]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--format` | `text` | Output format: `text`, `json`, or `sarif` |
| `--config` | `.mcplint.yaml` | Path to config file (auto-loaded from working directory if present) |
| `--fail-on` | `error` | Minimum severity that triggers exit code `1`: `error`, `warning`, `info`, `never` |
| `--no-color` | `false` | Disable ANSI colors in `text` output (also respects `NO_COLOR`) |
| `--version` | `false` | Print version and exit |

Exit codes:

- `0` - no findings at or above `--fail-on`
- `1` - one or more findings at or above `--fail-on`
- `2` - invalid flags, unreadable config, or invalid JSON/JSONC input

## pre-commit

Add `mcplint` to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/antoninalewicka/mcplint
    rev: v1.1.2
    hooks:
      - id: mcplint
```

Pass extra flags via `args` (for example `args: ["--fail-on=warning"]`).

## GitHub Actions (SARIF)

Use the composite action to lint MCP configs and upload SARIF results to GitHub Code Scanning:

```yaml
name: MCP Security Lint

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  mcplint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: antoninalewicka/mcplint@v1.1.2
        with:
          upload-sarif: true
```

Available inputs: `version` (default `latest`), `paths` (default `.`), `config`, `format` (`text`, `json`, `sarif`), `fail-on` (`error`, `warning`, `info`, `never`), `sarif-file` (default `mcplint.sarif`) and `upload-sarif` (default `false`).

## Configuration (`.mcplint.yaml`)

Create `.mcplint.yaml` in the repository root (or pass `--config <path>`) to suppress specific rules or allow trusted hosts. Add the `$schema` comment at the top for editor autocompletion and validation in VS Code / YAML Language Server:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/antoninalewicka/mcplint/main/schemas/mcplint.schema.json

# Ignore rules globally
ignore:
  - MCP009

# Ignore rules for specific servers
servers:
  internal-oauth-server:
    ignore:
      - MCP008

# Ignore rules for specific file globs
files:
  "examples/*.mcp.json":
    ignore:
      - MCP001

# Allow internal hosts for MCP004 (http) and MCP008 (unauthenticated https).
# Cloud metadata endpoints (MCP005) are never bypassed by allowed_hosts.
allowed_hosts:
  - mcp.corp.internal
  - "*.corp.local"
```

### Inline Ignore Comments (JSONC)

In JSONC files (such as `.vscode/mcp.json` or `.cursor/mcp.json`), suppress rules on a single server with a `// mcplint ignore=...` comment above the server, on the server line, or inside its block:

```jsonc
{
  "servers": {
    // mcplint ignore=MCP008 -- internal mTLS proxy
    "docs": {
      "url": "https://docs.corp.internal/mcp"
    },
    // mcplint ignore=MCP001,MCP006
    "local-fs": {
      "command": "npx",
      "args": ["-y", "@example/fs", "/"]
    }
  }
}
```

Use `// mcplint ignore=*` (or `all`) to ignore all rules for that server.

## License

[MIT](LICENSE)
