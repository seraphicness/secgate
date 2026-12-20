package glob

import "testing"

func TestMatch(t *testing.T) {
	cases := []struct {
		pattern, path string
		want          bool
	}{
		{"**/node_modules/**", "node_modules/a/b.js", true},
		{"**/node_modules/**", "web/node_modules/a.js", true},
		{"**/node_modules/**", "web/node_modules", false},
		{"**/node_modules/**", "web/not_node_modules/a.js", false},
		{"frontend/**", "frontend/app/a.tsx", true},
		{"frontend/**", "frontend", false},
		{"frontend/**", "frontendx/a", false},
		{"*.tf", "main.tf", true},
		{"*.tf", "infra/main.tf", false}, // * stays inside one segment
		{"**/*.tf", "infra/main.tf", true},
		{"**/*.tf", "main.tf", true},
		{"infra/*/main.tf", "infra/prod/main.tf", true},
		{"infra/*/main.tf", "infra/a/b/main.tf", false},
		{"a?c", "abc", true},
		{"a?c", "a/c", false},
		{"**", "anything/at/all", true},
		{"**", "", true},
		{"Dockerfile", "Dockerfile", true},
		{"Dockerfile", "docker/Dockerfile", false},
		{"**/Dockerfile*", "svc/Dockerfile.dev", true},
		// Regular-expression characters are literal.
		{"a.b", "axb", false},
		{"a+b(1)[x]", "a+b(1)[x]", true},
		{"file$", "file$", true},
		// Windows separators and "./" are normalised on both sides.
		{`backend\**`, `.\backend\src\main.rs`, true},
		{"./backend/**", "backend/src/main.rs", true},
	}
	for _, c := range cases {
		if got := Match(c.pattern, c.path); got != c.want {
			t.Errorf("Match(%q, %q) = %v, want %v", c.pattern, c.path, got, c.want)
		}
	}
}

func TestAny(t *testing.T) {
	if !Any([]string{"a/**", "b/**"}, "b/x") || Any([]string{"a/**"}, "b/x") || Any(nil, "x") {
		t.Fatal("Any is wrong")
	}
}

func TestText(t *testing.T) {
	cases := []struct {
		pattern, value string
		want           bool
	}{
		{"CVE-2024-1234", "CVE-2024-1234", true},
		{"CVE-2024-1234", "CVE-2024-12345", false},
		{"CVE-2024-*", "CVE-2024-1234", true},
		{"CVE-2024-*", "CVE-2023-1234", false},
		{"javascript.express.*", "javascript.express.security.audit.xss.direct-response-write", true},
		{"*", "API1:2023", true},
		{"GCP-00??", "GCP-0027", true},
		{"GCP-00??", "GCP-027", false},
		{"a.b", "axb", false},
		{"", "", true},
		{"", "x", false},
	}
	for _, c := range cases {
		if got := Text(c.pattern, c.value); got != c.want {
			t.Errorf("Text(%q, %q) = %v, want %v", c.pattern, c.value, got, c.want)
		}
	}
}
