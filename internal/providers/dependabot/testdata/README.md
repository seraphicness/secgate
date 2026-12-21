# Test data of the dependabot provider

Nothing here was made by hand except this file. All of it is published data or the record of an experiment;
none of it comes from a private project.

## schemastore/dependabot-2.0.json

The JSON Schema for `dependabot.yml` that SchemaStore publishes, fetched on 2026-12-21 from
<https://www.schemastore.org/dependabot-2.0.json> and kept unchanged
(SHA-256 `891027089ecaeaf235ba78fa6ec255542a49465e6cb71ffb92606a2d9edbc1ea`). `TestSchemaAgrees` walks it and
compares it with the tables of keys and values in `config.go`, which were taken from GitHub's documentation.
The schema is not GitHub's: where the two differ, the test names the difference instead of following either.

## docs/package-ecosystems.tsv

The YAML values of the table under `package-ecosystem` in GitHub's options reference, taken from the page by a
script on 2026-12-21. `TestCatalogueMatchesTheDocs` compares the catalogue with it.

## ruby/

How the Ruby built-ins behave that the open-source updater calls (dependabot-core v0.409.0, commit
`92e3ee853f42c4ebc9cc41f631bcf97e456a7daf`): `Dir.glob` with `File::FNM_DOTMATCH` for the patterns of
`directories`, `File.fnmatch?` under the four sets of flags of `file_filtering.rb` for `exclude-paths`, and
`YAML.safe_load` for the file itself.

`semantics.rb` is the script that made the three tables; it calls only those built-ins and runs nothing of
dependabot-core. It was run with Ruby 4.0.3 (Psych 5.4.0) on Windows, where the pinned source asks for Ruby
4.0.5 on Linux — a difference the tests cannot close.

- `dirglob.tsv`: a pattern, and the folders it gave back in the small tree the script builds (the first line
  lists every folder of that tree).
- `fnmatch.tsv`: a pattern, a path, and the answer under the flags `FNM_EXTGLOB`; `FNM_EXTGLOB|FNM_PATHNAME`;
  `FNM_EXTGLOB|FNM_PATHNAME|FNM_DOTMATCH`; `FNM_PATHNAME`. The first 1400 lines are chosen cases, the rest were
  made by chance from a fixed seed.
- `yaml.tsv`: a name, a YAML text (base64), and what `YAML.safe_load(text, symbolize_names: true)` made of it.
