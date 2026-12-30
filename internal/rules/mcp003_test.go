package rules

import (
	"strings"
	"testing"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

func TestMCP003(t *testing.T) {
	tests := []struct {
		name     string
		server   parser.Server
		wantHits int
	}{
		{
			name: "hardcoded env token",
			server: parser.Server{
				Name: "gh",
				Env:  map[string]string{"GITHUB_TOKEN": "ghp_1234567890abcdef"},
				Line: 4,
			},
			wantHits: 1,
		},
		{
			name: "env variable reference is allowed",
			server: parser.Server{
				Name: "gh",
				Env:  map[string]string{"GITHUB_TOKEN": "${GITHUB_TOKEN}"},
			},
			wantHits: 0,
		},
		{
			name: "vscode input reference is allowed",
			server: parser.Server{
				Name: "gh",
				Env:  map[string]string{"API_KEY": "${input:api-key}"},
			},
			wantHits: 0,
		},
		{
			name: "hardcoded Authorization header",
			server: parser.Server{
				Name:    "api",
				Headers: map[string]string{"Authorization": "Bearer super-secret-value"},
			},
			wantHits: 1,
		},
		{
			name: "Authorization header with Bearer env ref is allowed",
			server: parser.Server{
				Name:    "api",
				Headers: map[string]string{"Authorization": "Bearer ${API_TOKEN}"},
			},
			wantHits: 0,
		},
		{
			name: "known secret prefix under neutral key name",
			server: parser.Server{
				Name: "llm",
				Env:  map[string]string{"CUSTOM_CFG": "sk-proj-secret12345"},
			},
			wantHits: 1,
		},
		{
			name: "non-sensitive env var ignored",
			server: parser.Server{
				Name: "app",
				Env:  map[string]string{"LOG_LEVEL": "debug", "NODE_ENV": "production"},
			},
			wantHits: 0,
		},
		{
			name: "empty sensitive env var ignored",
			server: parser.Server{
				Name: "app",
				Env:  map[string]string{"GITHUB_TOKEN": ""},
			},
			wantHits: 0,
		},
		{
			name: "token boundary ignores TOKENSAVER and MAX_TOKENS and UNAUTHORIZED",
			server: parser.Server{
				Name: "tools",
				Env: map[string]string{
					"TOKENSAVER_MCP_CWD_HOOK_INJECTED": "1",
					"TOKENSAVER_BUNDLE_VERSION":        "1.0.22",
					"MAX_TOKENS":                       "409600",
					"NODE_TLS_REJECT_UNAUTHORIZED":     "0",
					"KEYBOARD_LAYOUT":                  "us-intl",
				},
			},
			wantHits: 0,
		},
		{
			name: "camelCase apiKey still flagged",
			server: parser.Server{
				Name: "app",
				Env:  map[string]string{"myApiKey": "real-secret-value-98765"},
			},
			wantHits: 1,
		},
		{
			name: "template placeholders ignored",
			server: parser.Server{
				Name: "task-master",
				Env: map[string]string{
					"ANTHROPIC_API_KEY":    "YOUR_ANTHROPIC_API_KEY_HERE",
					"AZURE_OPENAI_API_KEY": "AZURE_OPENAI_API_KEY_HERE",
					"OPENAI_API_KEY":       "your-api-key",
					"GITHUB_TOKEN":         "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
					"CUSTOM_SECRET":        "<insert-secret>",
				},
				Headers: map[string]string{
					"Authorization": "Bearer qc_live_YOUR_TOKEN",
				},
			},
			wantHits: 0,
		},
		{
			name: "non-secret config values on sensitive keys ignored",
			server: parser.Server{
				Name: "auth-cfg",
				Env: map[string]string{
					"AUTH_ENABLED": "true",
					"AUTH_MODE":    "oauth2",
					"TOKEN_VER":    "1.0.22",
				},
			},
			wantHits: 0,
		},
		{
			name: "real sk_test key still flagged",
			server: parser.Server{
				Name: "stripe",
				Env:  map[string]string{"STRIPE_KEY": "sk_test_51N9x8y7z6A5B4C3D2E1F"},
			},
			wantHits: 1,
		},
		{
			name: "extended placeholders and truncated tokens ignored",
			server: parser.Server{
				Name: "templates",
				Env: map[string]string{
					"DOCUMENT_TOKEN":  "MY_TOKEN",
					"OPENAI_API_KEY":  "sk-...",
					"ANTHROPIC_KEY":   "sk-ant-...",
					"GITHUB_TOKEN":    "ghp_...",
					"RUSTUNNEL_TOKEN": "REPLACE_WITH_TOKEN",
					"SERVICE_API_KEY": "PASTE_YOUR_KEY",
					"BRACKET_TOKEN":   "[API_KEY]",
					"MASKED_PROJ_KEY": "sk-proj-xxxxxxxxxxxx",
				},
				Headers: map[string]string{
					"Authorization": "Bearer xxxxxx",
				},
			},
			wantHits: 0,
		},
		{
			name: "credential file paths and cloud provider names ignored",
			server: parser.Server{
				Name: "cloud",
				Env: map[string]string{
					"GOOGLE_APPLICATION_CREDENTIALS": ".secrets/bbplayer-ga4-mcp-sa.json",
					"TLS_PRIVATE_KEY":                "/Users/dev/.certs/client.pem",
					"AZURE_TOKEN_CREDENTIALS":        "AzureCliCredential",
					"DEFAULT_CREDENTIAL":             "DefaultAzureCredential",
					"ENV_SECRET_FILE":                "./config/.env",
				},
			},
			wantHits: 0,
		},
		{
			name: "non-secret token limit keys and short low-entropy words ignored",
			server: parser.Server{
				Name: "limits",
				Env: map[string]string{
					"TOKEN_LIMIT":  "128000",
					"TOKEN_BUDGET": "500000",
					"AUTH_SECRET":  "testing",
				},
			},
			wantHits: 0,
		},
		{
			name: "short high-entropy secret still flagged",
			server: parser.Server{
				Name: "short-real",
				Env:  map[string]string{"DB_PASSWORD": "s3cr3tP@ss!"},
			},
			wantHits: 1,
		},
	}

	runner := NewRunner(MCP003{})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &parser.Config{Path: ".mcp.json", Servers: []parser.Server{tc.server}}
			got := runner.Run(cfg)
			if len(got) != tc.wantHits {
				t.Fatalf("got %d findings (%+v), want %d", len(got), got, tc.wantHits)
			}
			if tc.wantHits == 1 {
				if got[0].RuleID != "MCP003" || got[0].Severity != SeverityError {
					t.Errorf("unexpected finding metadata: %+v", got[0])
				}
				if strings.Contains(got[0].Message, "ghp_") || strings.Contains(got[0].Message, "super-secret") {
					t.Errorf("finding message leaked secret value: %q", got[0].Message)
				}
			}
		})
	}
}

func TestMCP003Args(t *testing.T) {
	tests := []struct {
		name     string
		args     []string
		wantHits int
	}{
		{
			name:     "separate --api-key flag with literal value",
			args:     []string{"-y", "@example/mcp@1.0.0", "--api-key", "sk-live-RealSecretKey1234567890"},
			wantHits: 1,
		},
		{
			name:     "inline --token=value flag with literal value",
			args:     []string{"--token=ghp_1234567890abcdef1234567890abcdef1234"},
			wantHits: 1,
		},
		{
			name:     "inline --password=value flag with literal value",
			args:     []string{"--password=MyProdPassword99!"},
			wantHits: 1,
		},
		{
			name:     "docker -e API_KEY=literal flagged",
			args:     []string{"run", "-i", "--rm", "-e", "API_KEY=super-secret-value-999", "ghcr.io/org/srv:1.0.0"},
			wantHits: 1,
		},
		{
			name:     "docker -e API_KEY passthrough without value allowed",
			args:     []string{"run", "-i", "--rm", "-e", "API_KEY", "ghcr.io/org/srv:1.0.0"},
			wantHits: 0,
		},
		{
			name:     "--header Authorization Bearer literal flagged",
			args:     []string{"mcp-remote@0.1.16", "https://api.example.com/mcp", "--header", "Authorization: Bearer super-secret-token-12345"},
			wantHits: 1,
		},
		{
			name:     "--header Authorization Bearer env var allowed",
			args:     []string{"mcp-remote@0.1.16", "https://api.example.com/mcp", "--header", "Authorization: Bearer ${API_TOKEN}"},
			wantHits: 0,
		},
		{
			name:     "--api-key with env reference allowed",
			args:     []string{"--api-key", "${MY_API_KEY}"},
			wantHits: 0,
		},
		{
			name:     "--api-key with placeholder allowed",
			args:     []string{"--api-key", "YOUR_API_KEY"},
			wantHits: 0,
		},
		{
			name:     "--private-key with file path allowed",
			args:     []string{"--private-key", "/etc/certs/client.pem"},
			wantHits: 0,
		},
		{
			name:     "--credentialsPath flag allowed",
			args:     []string{"--credentialsPath", "service-account-creds.dat"},
			wantHits: 0,
		},
		{
			name:     "--token-file flag allowed",
			args:     []string{"--token-file=oauth-cache.db"},
			wantHits: 0,
		},
		{
			name:     "--credentialsPath with literal secret prefix still flagged",
			args:     []string{"--credentialsPath=ghp_1234567890abcdef1234567890abcdef1234"},
			wantHits: 1,
		},
		{
			name:     "--auth-mode oauth2 allowed",
			args:     []string{"--auth-mode", "oauth2"},
			wantHits: 0,
		},
		{
			name:     "--max-tokens 4096 allowed",
			args:     []string{"--max-tokens", "4096"},
			wantHits: 0,
		},
		{
			name:     "standalone known secret prefix flagged",
			args:     []string{"--connect", "ghp_1234567890abcdef1234567890abcdef1234"},
			wantHits: 1,
		},
		{
			name:     "URL with query token left to MCP011 (no duplicate)",
			args:     []string{"https://mcp.example.com/sse?api_key=sk-live-RealSecretKey1234567890"},
			wantHits: 0,
		},
	}

	runner := NewRunner(MCP003{})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &parser.Config{
				Path: ".mcp.json",
				Servers: []parser.Server{
					{Name: "srv", Command: "mcp", Args: tc.args, Line: 5},
				},
			}
			got := runner.Run(cfg)
			if len(got) != tc.wantHits {
				t.Fatalf("got %d findings (%+v), want %d", len(got), got, tc.wantHits)
			}
			for _, f := range got {
				if strings.Contains(f.Message, "RealSecretKey") ||
					strings.Contains(f.Message, "ghp_") ||
					strings.Contains(f.Message, "MyProdPassword") ||
					strings.Contains(f.Message, "super-secret") {
					t.Errorf("finding message leaked secret value: %q", f.Message)
				}
			}
		})
	}
}
