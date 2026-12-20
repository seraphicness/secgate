// Package fixtures holds deliberately vulnerable input for secgate's own tests.
//
// Nothing here is ever deployed. The files keep a ".fixture" suffix so that no tool mistakes them for this
// repository's real manifests; internal/fixture copies them to their real names in a temporary repository.
package fixtures

import "embed"

// VulnRepo is the template of the vulnerable test repository.
//
//go:embed all:vulnrepo
var VulnRepo embed.FS
