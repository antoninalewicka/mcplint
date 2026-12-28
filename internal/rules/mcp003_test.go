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
