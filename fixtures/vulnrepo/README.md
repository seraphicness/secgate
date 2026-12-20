# vulnrepo — intentionally vulnerable fixture

**Never deploy or reuse anything in this folder.** Every file here contains a deliberate weakness so the
toolkit's self-test can prove that each scanner actually reports it.

The files end in `.fixture` so that nothing treats them as real manifests (no dependency alerts, no builds).
`internal/fixture` copies them to their real names in a temporary Git repository and adds freshly generated,
never-used fake credentials (so no credential-shaped string is ever committed here).
