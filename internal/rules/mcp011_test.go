package rules

import (
	"strings"
	"testing"

	"github.com/antoninalewicka/mcplint/internal/parser"
)

func TestMCP011(t *testing.T) {
	tests := []struct {
		name     string
		server   parser.Server
		wantHits int
		wantSev  Severity
	}{
		{
			name: "hardcoded user:pass in url userinfo",
			server: parser.Server{
				Name: "api",
				URL:  "https://admin:s3cr3tpass@mcp.example.com/sse",
				Line: 4,
			},
			wantHits: 1,
		},
		{
			name: "env ref password in url userinfo allowed",
			server: parser.Server{
				Name: "api",
				URL:  "https://admin:${API_PASS}@mcp.example.com/sse",
			},
			wantHits: 0,
		},
		{
			name: "token as username in url userinfo",
			server: parser.Server{
				Name: "gh",
				URL:  "https://ghp_1234567890abcdef@mcp.example.com/sse",
			},
			wantHits: 1,
		},
		{
			name: "plain username without password allowed",
			server: parser.Server{
				Name: "api",
				URL:  "https://readonly@mcp.example.com/sse",
			},
			wantHits: 0,
		},
		{
			name: "hardcoded api_key in query string",
			server: parser.Server{
				Name: "search",
				URL:  "https://mcp.example.com/sse?api_key=live-secret-999",
			},
			wantHits: 1,
		},
		{
			name: "hardcoded token in query string with hyphen",
			server: parser.Server{
				Name: "search",
				URL:  "https://mcp.example.com/sse?access-token=abc123",
			},
			wantHits: 1,
		},
		{
			name: "env ref in query string allowed",
			server: parser.Server{
				Name: "search",
				URL:  "https://mcp.example.com/sse?api_key=${SEARCH_API_KEY}",
			},
			wantHits: 0,
		},
		{
			name: "known secret prefix in neutral query param",
			server: parser.Server{
				Name: "llm",
				URL:  "https://mcp.example.com/sse?ctx=sk-proj-secret12345",
			},
			wantHits: 1,
		},
		{
			name: "hardcoded postgres password in args",
			server: parser.Server{
				Name:    "db",
				Command: "npx",
				Args:    []string{"-y", "@modelcontextprotocol/server-postgres@0.6.2", "postgresql://admin:s3cr3tpass@db.example.com:5432/app"},
			},
			wantHits: 1,
		},
		{
			name: "hardcoded dsn flag in args",
			server: parser.Server{
				Name:    "db",
				Command: "mcp-db",
				Args:    []string{"--dsn=postgres://admin:s3cr3tpass@db.example.com/app"},
			},
			wantHits: 1,
		},
		{
			name: "postgres url with env ref in args allowed",
			server: parser.Server{
				Name:    "db",
				Command: "npx",
				Args:    []string{"-y", "@modelcontextprotocol/server-postgres@0.6.2", "postgresql://admin:${DB_PASS}@db.example.com:5432/app"},
			},
			wantHits: 0,
		},
		{
			name: "non-sensitive query params allowed",
			server: parser.Server{
				Name: "docs",
				URL:  "https://mcp.example.com/sse?version=2&format=json",
			},
			wantHits: 0,
		},
		{
			name: "placeholder api_key in query string ignored",
			server: parser.Server{
				Name: "docs",
				URL:  "https://mcp.example.com/sse?api_key=YOUR_API_KEY_HERE",
			},
			wantHits: 0,
		},
		{
			name: "placeholder passwords in userinfo ignored",
			server: parser.Server{
				Name:    "db",
				Command: "mcp-db",
				Args: []string{
					"postgresql://admin:<password>@db.example.com/app",
					"postgresql://admin:your_password@db.example.com/app",
					"postgresql://admin:[PASSWORD]@db.example.com/app",
				},
			},
			wantHits: 0,
		},
		{
			name: "localhost postgres credentials downgraded to warning",
			server: parser.Server{
				Name:    "local-db",
				Command: "mcp-db",
				Args:    []string{"postgresql://admin:s3cr3tpass@localhost:5432/app"},
			},
			wantHits: 1,
			wantSev:  SeverityWarning,
		},
		{
			name: "host.docker.internal credentials downgraded to warning",
			server: parser.Server{
				Name:    "docker-db",
				Command: "mcp-db",
				Args:    []string{"postgresql://admin:s3cr3tpass@host.docker.internal:5432/app"},
			},
			wantHits: 1,
			wantSev:  SeverityWarning,
		},
		{
			name: "dev default postgres:postgres credentials downgraded to warning",
			server: parser.Server{
				Name:    "dev-db",
				Command: "mcp-db",
				Args:    []string{"postgresql://postgres:postgres@db.dev.internal:5432/app"},
			},
			wantHits: 1,
			wantSev:  SeverityWarning,
		},
		{
			name: "hardcoded postgres password in env DATABASE_URL",
			server: parser.Server{
				Name:    "db",
				Command: "mcp-postgres",
				Env:     map[string]string{"DATABASE_URL": "postgresql://admin:s3cr3tpass@db.example.com:5432/app"},
			},
			wantHits: 1,
			wantSev:  SeverityError,
		},
		{
			name: "hardcoded redis password without username in env REDIS_URL",
			server: parser.Server{
				Name:    "cache",
				Command: "mcp-redis",
				Env:     map[string]string{"REDIS_URL": "redis://:s3cr3tpass@redis.example.com:6379/0"},
			},
			wantHits: 1,
			wantSev:  SeverityError,
		},
		{
			name: "hardcoded api_key in env URL query param",
			server: parser.Server{
				Name:    "search",
				Command: "mcp-search",
				Env:     map[string]string{"ENDPOINT_URL": "https://api.example.com/v1?api_key=live-secret-999"},
			},
			wantHits: 1,
			wantSev:  SeverityError,
		},
		{
			name: "localhost DATABASE_URL in env downgraded to warning",
			server: parser.Server{
				Name:    "local-db",
				Command: "mcp-postgres",
				Env:     map[string]string{"DATABASE_URL": "postgresql://admin:s3cr3tpass@localhost:5432/app"},
			},
			wantHits: 1,
			wantSev:  SeverityWarning,
		},
		{
			name: "env DATABASE_URL with dynamic password ref allowed",
			server: parser.Server{
				Name:    "db",
				Command: "mcp-postgres",
				Env:     map[string]string{"DATABASE_URL": "postgresql://admin:${DB_PASS}@db.example.com:5432/app"},
			},
			wantHits: 0,
		},
		{
			name: "env DATABASE_URL with dynamic ref allowed",
			server: parser.Server{
				Name:    "db",
				Command: "mcp-postgres",
				Env:     map[string]string{"DATABASE_URL": "${DATABASE_URL}"},
			},
			wantHits: 0,
		},
		{
			name: "env URL without credentials allowed",
			server: parser.Server{
				Name:    "api",
				Command: "mcp-api",
				Env:     map[string]string{"API_URL": "https://api.example.com/v1"},
			},
			wantHits: 0,
		},
	}

	runner := NewRunner(MCP011{})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &parser.Config{Path: ".mcp.json", Servers: []parser.Server{tc.server}}
			got := runner.Run(cfg)
			if len(got) != tc.wantHits {
				t.Fatalf("got %d findings (%+v), want %d", len(got), got, tc.wantHits)
			}
			if tc.wantHits == 1 {
				wantSev := tc.wantSev
				if wantSev == "" {
					wantSev = SeverityError
				}
				if got[0].RuleID != "MCP011" || got[0].Severity != wantSev {
					t.Errorf("unexpected finding metadata: got %+v, want severity %q", got[0], wantSev)
				}
				if strings.Contains(got[0].Message, "s3cr3tpass") || strings.Contains(got[0].Message, "live-secret-999") {
					t.Errorf("finding message leaked secret value: %q", got[0].Message)
				}
			}
		})
	}
}
