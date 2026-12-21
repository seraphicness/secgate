// Command secgate is the security gate: it runs the checks on a tree, judges what they found against the
// policy of a configuration kept outside that tree, and writes the result files and reports.
//
// # Commands
//
//	secgate scan --out DIR [options] TREE   run the gate on TREE
//	secgate report --in DIR --format F      render the saved result of a scan in another format
//	secgate tools [options] [NAME...]       fetch the pinned tools into the cache and verify them
//	secgate checks [--json]                 list the providers and their checks
//	secgate version                         print the version and the pinned tools
//
// The help text (secgate help, secgate <command> -h) is in Korean, as is everything else a user reads.
//
// # Exit status
//
//	0  pass: the gate let the deploy through (scan); the command did what it was asked (the others)
//	1  blocked: the policy stops the deploy (scan only)
//	2  error or incomplete: the gate could not judge, the run was interrupted, a result or report could not
//	   be written, a path or configuration was refused, a tool could not be fetched or verified
//	3  usage: an unknown option, a missing or malformed value, a missing or extra argument
//
// An incomplete run never ends with 0: a scan that was interrupted, in which the engine failed, or whose files
// could not all be written ends with 2 whatever the verdict was, and the saved decision says why.
//
// # Where things are read from and written to
//
// The tree is what is being judged (docs/architecture.md §8): nothing inside it may choose the configuration
// or the policy files. secgate scan therefore
//
//   - reads the configuration from --config, and refuses a file inside the tree unless --trust-tree-config is
//     given. Without --config it uses the built-in defaults; when the tree carries a configuration of its own
//     (config.FileNames) that is an error, so that nobody believes the tree's file was applied — --defaults
//     says that the built-in defaults are meant, --trust-tree-config that the tree's own file is.
//   - reads the files the configuration refers to (baseline, attestations) from the policy folder: --policy-dir,
//     else the folder of the configuration file, else a new empty folder. It never is the tree, never lies in
//     it and never contains it, unless --trust-tree-config is given. (engine.Runner leaves an empty PolicyDir
//     empty and never takes the tree for it; this command still always names a folder.)
//   - writes into --out, which must not exist or be an empty folder, and must not lie in the tree unless
//     --allow-out-in-tree is given. Files are created, never overwritten.
//
// Paths are compared after links are resolved, and without regard to case on Windows and macOS.
//
// # Output
//
// --out receives results/<provider>.json (one per provider run, written by the engine, and coverage.json),
// decision.json (secgate.decision/v1), run.json (secgate.run/v1: what was run and whether it finished), and
// the reports asked for with --format: summary.md (job summary, at most 1 MiB), comment.md (pull-request
// comment, at most 65,536 bytes), sarif/secgate-NNN.sarif, and coverage-matrix.json when standards were judged.
// --annotations N prints up to N GitHub Actions annotations on the standard output.
//
// Progress lines go to the standard error, masked by the engine and made harmless here for a terminal and the
// log of a CI job (a workflow command or an escape sequence in a file name is not passed on).
//
// Ctrl-C (or SIGTERM) cancels the run: every provider is told to stop, what was found until then is kept, the
// decision gets an error that says the run was interrupted, and the exit status is 2. A second Ctrl-C ends the
// program at once.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// version is set when a release is built (-ldflags "-X main.version=...").
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	go func() {
		// After the first signal the default handling comes back: a second Ctrl-C ends the program at once.
		<-ctx.Done()
		stop()
	}()
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr, defaultApp())
	stop()
	os.Exit(code)
}
