// Package providers lists the providers built into secgate.
//
// Adding a provider is one line in All: the import of its package and its New. The command line registers
// what All returns and nothing else; the engine knows no provider by name.
//
// The coverage judgement (internal/coverage) is not listed: it judges the results of the other providers and
// is run by the command line after them, with their descriptions and results (coverage.Run).
package providers

import (
	"github.com/seraphicness/secgate/internal/engine"
	"github.com/seraphicness/secgate/internal/plugin"
	"github.com/seraphicness/secgate/internal/providers/cargoaudit"
	"github.com/seraphicness/secgate/internal/providers/checkov"
	"github.com/seraphicness/secgate/internal/providers/codeql"
	"github.com/seraphicness/secgate/internal/providers/cosign"
	"github.com/seraphicness/secgate/internal/providers/dependabot"
	"github.com/seraphicness/secgate/internal/providers/gcp"
	"github.com/seraphicness/secgate/internal/providers/gitleaks"
	"github.com/seraphicness/secgate/internal/providers/redteam"
	"github.com/seraphicness/secgate/internal/providers/routes"
	"github.com/seraphicness/secgate/internal/providers/semgrep"
	"github.com/seraphicness/secgate/internal/providers/suppressions"
	"github.com/seraphicness/secgate/internal/providers/trivy"
	"github.com/seraphicness/secgate/internal/providers/zap"
	"github.com/seraphicness/secgate/internal/providers/zizmor"
	"github.com/seraphicness/secgate/internal/script"
)

// All returns a new instance of every built-in provider, sorted by provider id. A new provider is added as
// one more line, in its place in that order.
func All() []engine.Provider {
	return []engine.Provider{
		cargoaudit.New(),
		checkov.New(),
		codeql.New(),
		cosign.New(),
		dependabot.New(),
		gcp.New(),
		gitleaks.New(),
		plugin.NewProtoScan(),
		redteam.New(),
		routes.New(),
		script.New(),
		semgrep.New(),
		suppressions.New(),
		trivy.New(),
		zap.New(),
		zizmor.New(),
	}
}
