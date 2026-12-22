# mcplint

[![CI](https://github.com/antoninalewicka/mcplint/actions/workflows/ci.yml/badge.svg)](https://github.com/antoninalewicka/mcplint/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/antoninalewicka/mcplint.svg)](https://pkg.go.dev/github.com/antoninalewicka/mcplint)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Static security linter and `pre-commit` hook for MCP configuration files (`.mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`, `claude_desktop_config.json`).

Written in Go. Supports JSON and JSONC (comments and trailing commas), runs offline with no external services, and outputs plain text, JSON, or SARIF 2.1.0.

## What it catches

- Unpinned `npx`, `uvx`, `bunx`, and Docker/Podman images (`:latest` or untagged)
- Hardcoded tokens and API keys in `env` and `headers`
- Remote `http://` endpoints and cloud metadata addresses (`169.254.169.254`, `metadata.google.internal`)
- Overly broad filesystem paths (`/`, `~`, `$HOME`, `C:\`) and dangerous flags (`--privileged`, `--no-sandbox`, `-v /:/...`)
- Unauthenticated remote `https://` servers and shell wrappers (`sh -c`, `bash -c`)

## Install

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
  hint: Pin an exact version (e.g. pkg@1.2.3 or pkg==1.2.3) to prevent supply-chain drift
examples/insecure.mcp.json:3  error    MCP006  [filesystem] server "filesystem" exposes overly broad filesystem path "/"
  hint: Scope filesystem access to a dedicated project or workspace subdirectory
examples/insecure.mcp.json:11  error    MCP003  [github] server "github" has hardcoded secret in env.GITHUB_PERSONAL_ACCESS_TOKEN
  hint: Use an environment variable (${ENV_VAR}) or VS Code input (${input:secret-id}) instead of a literal value
examples/insecure.mcp.json:21  error    MCP005  [cloud-meta] server "cloud-meta" references cloud metadata endpoint "169.254.169.254" in url
  hint: Remove cloud metadata addresses to prevent SSRF and cloud credential theft

Found 11 issues (9 errors, 2 warnings)
```

## Rules

| Rule | Severity | Description |
| --- | --- | --- |
| `MCP001` | `error` | Unpinned `npx`, `uvx`, or `bunx` package (missing exact version) |
| `MCP002` | `error` | Unpinned Docker/Podman image (`:latest` or missing tag/digest) |
| `MCP003` | `error` | Hardcoded secret in `env` or `headers` (allows `${ENV}` and `${input:...}`) |
| `MCP004` | `error` | Unencrypted `http://` URL for a remote MCP server (localhost allowed) |
| `MCP005` | `error` | Cloud metadata endpoint reference (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`) |
| `MCP006` | `error` | Overly broad filesystem path in server arguments (`/`, `~`, `$HOME`, `C:\`) |
| `MCP007` | `error` | Dangerous execution flags (`--privileged`, `--allow-all`, `--no-sandbox`, `-v /:/...`) |
| `MCP008` | `warning` | Remote `https://` MCP server without authentication headers |
| `MCP009` | `warning` | Shell wrapper invocation (`sh -c`, `bash -c`, `cmd /c`, `powershell -Command`) |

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
