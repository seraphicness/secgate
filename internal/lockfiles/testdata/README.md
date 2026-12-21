# Lock files for the tests

    <group>/<format>/<case>/<file name>.fixture

`<format>` is one of `lockfiles.Formats()`. Every case holds exactly one lock file of that format under the
name its package manager gives it, and whatever it needs next to it (Julia's `Project.toml`). The suffix
`.fixture` keeps tools from taking these files for the lock files of this repository; the tests strip it.

| Group | What is in it | What the tests hold it to |
|---|---|---|
| `listed` | lock files that list at least one package | Trivy reports the file with a package; `ProvablyEmpty` is false |
| `empty` | lock files of projects without any dependency | Trivy does not report the file; `ProvablyEmpty` is true |

The unit tests check the `ProvablyEmpty` half on every run. The integration tests
(`SECGATE_INTEGRATION=1`) give the same files to the pinned Trivy and check the other half, and use
`listed/<format>/one` as the content of the tree that compares `Recognise` with Trivy.

## Where the files come from

Written by the package manager itself, for a project made only for this purpose (names such as `sample-one`;
nothing but public package names and registry addresses in them):

| Tool | Files |
|---|---|
| npm 11.12.1 | `listed/npm/one`, `empty/npm/v3`, `empty/npm/v2`, `empty/npm/v1`, `empty/npm/metadata` |
| Bun 1.4.4 | `listed/bun/one`, `listed/bun/workspace-only` |
| Cargo 1.100.1 | `listed/cargo/one`, `listed/cargo/project-only` |
| Go 1.26.2 (`go mod tidy`) | `listed/gomod/one`, `listed/gomod/module-only` |
| uv 0.11.9 (`uv lock`) | `listed/uv/one`, `listed/uv/project-only`, `empty/uv/no-project`, `empty/uv/options` |
| uv 0.11.9 (`uv export`) | `listed/pip/one`, `empty/pip/comments`, `listed/pylock/one`, `empty/pylock/uv` |
| pip 26.0.1 (`pip lock`) | `listed/pylock/project-only`, `empty/pylock/pip` (CR LF line ends, as pip wrote them) |
| Bundler 4.0.11 | `listed/bundler/one`, `empty/bundler/v4` |

Everything else was written by hand after the format its package manager documents and writes: the tools
were not at hand. None of the files is copied from Trivy or from any other project.

The formats without a proof (see `empty.go`) have no case under `empty`. Bun deletes its lock file when a
project has no dependency; `Cargo.lock`, `go.mod`, `pom.xml` and `*.deps.json` name the project itself, which
Trivy lists as a package: `project-only` and `module-only` under `listed` are such files. (Cargo writes a lock
file without any package only for a workspace without members, in which it builds nothing.) uv (for a project)
and `pip lock .` write the project into the lock file in the same way.
