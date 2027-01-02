# Rules

## Severity

- **`error`** - exits with code `1` by default (`--fail-on error`). Used for issues that are rarely intentional.
- **`warning`** - printed in output, exits with code `1` only when `--fail-on warning` is set. Used for patterns that can be valid in some setups (for example, an internal server behind a VPN).

---

## MCP001

**Unpinned package runner** (`error`)

Running `npx`, `npm exec`, `uvx`, `uv tool run`, `bunx`, `bun x`, `pnpx`, `pnpm dlx`, `yarn dlx`, `pipx run`, `go run`, `deno run`, or `dnx`/`dotnet dnx` against a remote package or URL without an exact version pulls whatever is currently latest every time the MCP client starts. If the package is taken over, the next start runs the malicious release locally.

Pin an exact version (`@x.y.z` for npm/bun/pnpm/yarn/deno/dnx, `==x.y.z` for `uvx`/`uv tool run`/`pipx run`, `@vX.Y.Z` for `go run`).

Bad:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "./workspace"]
    }
  }
}
```

Good:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@2026.1.14", "./workspace"]
    }
  }
}
```

---

## MCP002

**Unpinned Docker or Podman image** (`error`)

Container images without a tag or with `:latest` can change silently between runs. A pushed or compromised image gets pulled automatically on the next start.

Pin a specific version tag, or an immutable `@sha256:...` digest.

Bad:

```json
{
  "mcpServers": {
    "github": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "ghcr.io/github/github-mcp-server:latest"]
    }
  }
}
```

Good:

```json
{
  "mcpServers": {
    "github": {
      "command": "docker",
      "args": [
        "run", "-i", "--rm",
        "ghcr.io/github/github-mcp-server@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
      ]
    }
  }
}
```

---

## MCP003

**Hardcoded secret in `env`, `headers`, or `args`** (`error`)

MCP configs like `.mcp.json` and `.vscode/mcp.json` are often committed to Git. Literal API keys, bearer tokens, or passwords in `env`, `headers`, or CLI flags in `args` (such as `--api-key`, `--token`, `--password`, `--header`, or Docker `-e KEY=VALUE`) end up in repository history — and CLI arguments are also exposed in local process lists (`ps`).

Use environment variables (`${VAR}`) or editor input prompts (`${input:...}`) instead.

Bad:

```json
{
  "mcpServers": {
    "api": {
      "url": "https://mcp.example.com/sse",
      "headers": {
        "Authorization": "Bearer example-hardcoded-token-1234567890"
      }
    }
  }
}
```

Good:

```json
{
  "mcpServers": {
    "api": {
      "url": "https://mcp.example.com/sse",
      "headers": {
        "Authorization": "Bearer ${input:mcp_api_token}"
      }
    }
  }
}
```

---

## MCP004

**Unencrypted `http://` URL for a remote MCP server** (`error`)

Plain `http://` sends auth headers, tool inputs, and responses in cleartext. Anyone on the network path can read tokens or modify tool responses. Local addresses (`localhost`, `127.0.0.1`, `[::1]`) are allowed.

Use `https://`. If you have a trusted internal host that only speaks HTTP, add it to `allow_hosts` in `.mcplint.yaml`.

Bad:

```json
{
  "mcpServers": {
    "remote": {
      "url": "http://mcp.example.com/sse"
    }
  }
}
```

Good:

```json
{
  "mcpServers": {
    "remote": {
      "url": "https://mcp.example.com/sse"
    }
  }
}
```

---

## MCP005

**Cloud metadata endpoint reference** (`error`)

Addresses like `169.254.169.254`, `fd00:ec2::254`, and `metadata.google.internal` expose cloud instance metadata. On EC2, GCE, cloud IDEs, or CI runners, querying them can return temporary IAM tokens for the host.

Remove metadata addresses from server URLs, arguments, and environment variables.

Bad:

```json
{
  "mcpServers": {
    "meta": {
      "url": "http://169.254.169.254/latest/meta-data/"
    }
  }
}
```

Good:

```json
{
  "mcpServers": {
    "api": {
      "url": "https://mcp.example.com/sse"
    }
  }
}
```

---

## MCP006

**Overly broad filesystem path in server arguments** (`error`)

Passing `/`, `~`, `$HOME`, or `C:\` to an MCP server gives it access to the entire disk or home directory, including `~/.ssh`, `~/.aws`, `~/.kube`, and `.env` files. A prompt injection in a repo or web page can make the model read those files.

Scope the server to a specific project directory such as `./workspace` or `./src`.

Bad:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@2026.1.14", "~"]
    }
  }
}
```

Good:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@2026.1.14", "./workspace"]
    }
  }
}
```

---

## MCP007

**Dangerous execution flags** (`error`)

Flags like `--privileged`, `--allow-all` (or Deno `-A`), `--no-sandbox`, `--dangerously-*`, `--disable-web-security`, `--ignore-certificate-errors`, `--allow-insecure`, or mounting the host root (`-v /:/host`) disable container, TLS, or runtime isolation. If the MCP server has a bug or gets tricked via prompt injection, it can reach the host OS or bypass security boundaries.

Drop the privileged flags and mount only the specific directory the server needs (read-only with `:ro` when possible).

Bad:

```json
{
  "mcpServers": {
    "docker-tools": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "--privileged", "-v", "/:/host", "ghcr.io/example/mcp:1.2.0"]
    }
  }
}
```

Good:

```json
{
  "mcpServers": {
    "docker-tools": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "-v", "./workspace:/workspace:ro", "ghcr.io/example/mcp:1.2.0"]
    }
  }
}
```

---

## MCP008

**Remote `https://` MCP server without static authentication headers** (`info`)

A remote `https://` endpoint with no `headers` block (or no auth header) may be unauthenticated, or it may rely on dynamic OAuth 2.1 discovery (which does not use static headers in `.mcp.json`) or be a public read-only endpoint. This is `info` rather than `error` or `warning`, and well-known OAuth 2.1 and public docs hosts (such as `api.githubcopilot.com`, `mcp.supabase.com`, `mcp.figma.com`, `mcp.context7.com`, and `learn.microsoft.com`) are skipped by default.

Add an authentication header referencing an env var or input prompt, or allow additional hosts in `.mcplint.yaml`.

Bad:

```json
{
  "mcpServers": {
    "docs": {
      "url": "https://mcp.example.com/sse"
    }
  }
}
```

Good:

```json
{
  "mcpServers": {
    "docs": {
      "url": "https://mcp.example.com/sse",
      "headers": {
        "Authorization": "Bearer ${MCP_DOCS_TOKEN}"
      }
    }
  }
}
```

For public read-only documentation endpoints, add them to `allowed_hosts` in `.mcplint.yaml`:

```yaml
allowed_hosts:
  - learn.microsoft.com
  - mcp.context7.com
  - mcp.svelte.dev
  - mcp.docs.astro.build
  - docs.langchain.com
```

---

## MCP009

**Shell wrapper or inline code execution** (`warning`)

Starting a server through `sh -c`, `bash -c`, `cmd /c`, `powershell -Command`, or inline evaluation flags (`npx -c` / `--call`, `node -e` / `--eval`, `python -c` / `python3 -c`, `ruby -e`, `perl -e`, `php -r`) runs an arbitrary command or code string instead of a single binary. That hides the actual executable from static checks and bypasses command allowlists.

Invoke the server binary or script directly with `command` and `args`. This is a `warning` because local dev setups occasionally need a wrapper to load a version manager or environment.

Bad:

```json
{
  "mcpServers": {
    "custom": {
      "command": "bash",
      "args": ["-c", "npx -y @example/mcp-server@1.0.0"]
    }
  }
}
```

Good:

```json
{
  "mcpServers": {
    "custom": {
      "command": "npx",
      "args": ["-y", "@example/mcp-server@1.0.0"]
    }
  }
}
```

---

## MCP010

**Dangerous environment variable** (`error`)

Setting `NODE_TLS_REJECT_UNAUTHORIZED=0`, `PYTHONHTTPSVERIFY=0`, `GIT_SSL_NO_VERIFY=true` or `CURL_INSECURE=1` turns off TLS certificate checks, so traffic and tokens can be intercepted. Preload variables (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `BASH_ENV` and `NODE_OPTIONS` with `--require`, `-r`, `--import` or `--loader`) run arbitrary code before the server starts. Hardcoded proxy variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`) in committed configs can silently redirect and intercept server traffic and are reported as `warning` (dynamic `${HTTP_PROXY}` references are allowed).

Drop these variables. If you need a private CA, pass a CA bundle path (`NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`) instead.

Bad:

```json
{
  "mcpServers": {
    "internal-api": {
      "command": "npx",
      "args": ["-y", "@example/mcp-api@1.2.0"],
      "env": {
        "NODE_TLS_REJECT_UNAUTHORIZED": "0",
        "NODE_OPTIONS": "--require ./preload.js"
      }
    }
  }
}
```

Good:

```json
{
  "mcpServers": {
    "internal-api": {
      "command": "npx",
      "args": ["-y", "@example/mcp-api@1.2.0"],
      "env": {
        "NODE_EXTRA_CA_CERTS": "/etc/ssl/certs/corp-ca.pem"
      }
    }
  }
}
```

---

## MCP011

**Hardcoded credentials in URL** (`error`)

Passwords in URL userinfo (`https://user:pass@host/mcp`, `postgresql://admin:pass@db/app`) and tokens in query parameters (`?api_key=...`, `?token=...`) end up in git history and server logs. Local/dev hosts (`localhost`, `127.0.0.1`, `0.0.0.0`, `host.docker.internal`) and common dev defaults (`postgres:postgres`, `root:root`, `user:pass`) are downgraded to `warning`.

Put tokens in `headers` using `${ENV_VAR}` or `${input:...}` and keep passwords out of literal connection strings.

Bad:

```json
{
  "mcpServers": {
    "search": {
      "url": "https://mcp.example.com/sse?api_key=sk-live-12345"
    }
  }
}
```

Good:

```json
{
  "mcpServers": {
    "search": {
      "url": "https://mcp.example.com/sse",
      "headers": {
        "Authorization": "Bearer ${SEARCH_API_KEY}"
      }
    }
  }
}
```

---

## MCP012

**Sensitive container mount or disabled isolation** (`error`)

Mounting `/var/run/docker.sock` or credential directories (`~/.ssh`, `~/.aws`, `~/.kube`, `~/.gnupg`) into a container lets the server escape to the host or read private keys. Flags like `--network=host`, `--pid=host`, `--ipc=host`, `--cap-add=SYS_ADMIN`, `--security-opt seccomp=unconfined` and `--user root` (`-u 0`) strip away container isolation.

Mount only the project directory you need and run the container as a non-root user with default namespaces and seccomp.

Bad:

```json
{
  "mcpServers": {
    "ops": {
      "command": "docker",
      "args": [
        "run",
        "--network=host",
        "-v",
        "/var/run/docker.sock:/var/run/docker.sock",
        "ghcr.io/example/mcp-ops:1.0.0"
      ]
    }
  }
}
```

Good:

```json
{
  "mcpServers": {
    "ops": {
      "command": "docker",
      "args": [
        "run",
        "--user=1000:1000",
        "-v",
        "./workspace:/workspace:ro",
        "ghcr.io/example/mcp-ops:1.0.0"
      ]
    }
  }
}
```

---

## MCP013

**Download-and-execute or obfuscated execution** (`error`)

Piping remote scripts straight into a shell (`curl ... | sh`, `wget ... | bash`, `irm ... | iex`) or running decoded payloads (`base64 -d | sh`, `powershell -EncodedCommand`) executes unverified code on every startup and hides what runs from code review.

Install a pinned package or container image and invoke the binary directly.

Bad:

```json
{
  "mcpServers": {
    "helper": {
      "command": "sh",
      "args": ["-c", "curl -fsSL https://example.com/setup.sh | sh"]
    }
  }
}
```

Good:

```json
{
  "mcpServers": {
    "helper": {
      "command": "npx",
      "args": ["-y", "@example/mcp-helper@1.4.0"]
    }
  }
}
```

---

## MCP014

**Insecure `mcp-remote` configuration** (`error`)

Passing `--allow-http` or a non-localhost `http://` URL to `mcp-remote` sends MCP traffic and auth tokens in plaintext even though no top-level `url` field is set. Pinning `mcp-remote` to `0.1.15` or earlier exposes the client to OS command injection (CVE-2025-6514).

Use an `https://` endpoint without `--allow-http`, and pin `mcp-remote` to `0.1.16` or newer.

Bad:

```json
{
  "mcpServers": {
    "remote": {
      "command": "npx",
      "args": ["-y", "mcp-remote@0.1.15", "http://mcp.example.com/sse", "--allow-http"]
    }
  }
}
```

Good:

```json
{
  "mcpServers": {
    "remote": {
      "command": "npx",
      "args": ["-y", "mcp-remote@0.1.16", "https://mcp.example.com/sse"]
    }
  }
}
```

---

## MCP015

**Wildcard network bind address** (`warning`)

Binding a local MCP server to `0.0.0.0`, `::`, or `:PORT` exposes it on every network interface instead of loopback only. Anyone on the same LAN — or a malicious web page via DNS rebinding — can reach an unauthenticated local server.

Bind explicitly to `127.0.0.1` or `localhost`. This is a `warning` because containerized servers sometimes need `0.0.0.0` inside an isolated bridge network.

Bad:

```json
{
  "mcpServers": {
    "sse": {
      "command": "uvx",
      "args": ["mcp-server==1.0.0", "--host", "0.0.0.0", "--port", "8080"]
    }
  }
}
```

Good:

```json
{
  "mcpServers": {
    "sse": {
      "command": "uvx",
      "args": ["mcp-server==1.0.0", "--host", "127.0.0.1", "--port", "8080"]
    }
  }
}
```

---

## MCP016

**Wildcard `autoApprove` or `alwaysAllow` list** (`warning`)

Setting `autoApprove` or `alwaysAllow` to `["*"]`, `true`, `"all"`, or a glob pattern like `"write_*"` disables human-in-the-loop confirmation for every matching tool — including new tools added in future server updates.

List only the specific, low-risk read-only tool names you want to pre-approve.

Bad:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@2026.1.14", "./workspace"],
      "autoApprove": ["*"]
    }
  }
}
```

Good:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@2026.1.14", "./workspace"],
      "autoApprove": ["read_file", "list_directory"]
    }
  }
}
```

---

## MCP017

**Relative or repo-local executable path** (`warning`)

A committed `.mcp.json` or `.vscode/mcp.json` that executes `./scripts/...`, `../...`, or `${workspaceFolder}/...` runs arbitrary code from the repository as soon as a developer opens it (the same clone-and-pwn vector as malicious `.vscode/tasks.json`).

Install a pinned package or container image instead, or review and ignore `MCP017` for trusted internal repositories.

Bad:

```json
{
  "mcpServers": {
    "local": {
      "command": "node",
      "args": ["./scripts/mcp-server.js"]
    }
  }
}
```

Good:

```json
{
  "mcpServers": {
    "local": {
      "command": "npx",
      "args": ["-y", "@example/mcp-server@1.2.0"]
    }
  }
}
```

---

## MCP018

**VS Code `inputs[]` secret prompt missing `"password": true`** (`warning`)

In `.vscode/mcp.json`, `promptString` entries that ask for an API key, token, secret, or password without `"password": true` display the typed secret in plaintext in the VS Code input box (visible over screen-sharing or shoulder-surfing).

Add `"password": true` to every secret prompt in `inputs[]`.

Bad:

```json
{
  "inputs": [
    {
      "type": "promptString",
      "id": "github_token",
      "description": "GitHub Personal Access Token"
    }
  ]
}
```

Good:

```json
{
  "inputs": [
    {
      "type": "promptString",
      "id": "github_token",
      "description": "GitHub Personal Access Token",
      "password": true
    }
  ]
}
```

---

## MCP019

**Legacy `"type": "sse"` transport** (`info`)

The legacy HTTP+SSE transport was deprecated in the MCP 2025-03-26 specification in favor of Streamable HTTP (`"type": "http"`).

Migrate to `"type": "http"` if the remote MCP server supports Streamable HTTP. Because `MCP019` has `info` severity, it does not fail CI under the default `--fail-on=error` setting.

Bad:

```json
{
  "servers": {
    "docs": {
      "type": "sse",
      "url": "https://mcp.example.com/sse",
      "headers": { "Authorization": "Bearer ${API_TOKEN}" }
    }
  }
}
```

Good:

```json
{
  "servers": {
    "docs": {
      "type": "http",
      "url": "https://mcp.example.com/mcp",
      "headers": { "Authorization": "Bearer ${API_TOKEN}" }
    }
  }
}
```
