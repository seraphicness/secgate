// Package decoy makes text that is shaped like a credential and is valid nowhere.
//
// secgate plants such text where a scanner must find it — at the end of a copy of the Git history, in a small
// tree scanned next to the real one — to prove that the scanner's rules were active. The fixtures use it too.
// Everything is generated when it is needed: no credential-shaped string lives in secgate's own source.
package decoy

import "crypto/rand"

const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// minDistinct is how many different characters a token must have. A scanner may dismiss text with few distinct
// characters as too regular to be a credential.
const minDistinct = 24

// GitHubToken returns random text in the shape of a GitHub personal access token.
func GitHubToken() (string, error) {
	for {
		raw := make([]byte, 36)
		if _, err := rand.Read(raw); err != nil {
			return "", err
		}
		distinct := make(map[byte]bool, len(raw))
		for i, b := range raw {
			raw[i] = alphabet[int(b)%len(alphabet)]
			distinct[raw[i]] = true
		}
		if len(distinct) >= minDistinct {
			return "ghp_" + string(raw), nil
		}
	}
}
