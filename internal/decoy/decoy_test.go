package decoy

import (
	"regexp"
	"testing"
)

func TestGitHubToken(t *testing.T) {
	shape := regexp.MustCompile(`^ghp_[0-9A-Za-z]{36}$`)
	seen := make(map[string]bool)
	for range 200 {
		token, err := GitHubToken()
		if err != nil {
			t.Fatal(err)
		}
		if !shape.MatchString(token) {
			t.Fatalf("%q does not have the shape of a GitHub personal access token", token)
		}
		distinct := make(map[rune]bool)
		for _, r := range token[4:] {
			distinct[r] = true
		}
		if len(distinct) < minDistinct {
			t.Fatalf("%q has only %d distinct characters", token, len(distinct))
		}
		if seen[token] {
			t.Fatalf("the same token came out twice: %q", token)
		}
		seen[token] = true
	}
}
