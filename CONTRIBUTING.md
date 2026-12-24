# Contributing

Thanks for your interest in KomaShare.

## Ground rules

- **Zero runtime dependencies.** The Worker must stay a single file
  (`src/worker.js`) using only platform APIs. PRs adding npm dependencies
  will be asked to justify why the platform cannot do it.
- **Security changes need tests.** Anything touching auth, sessions, role
  checks, path validation, or ZIP handling must come with a test in
  `tests/` proving the behavior (especially the rejection paths).
- **No secrets in the repo.** Config examples use placeholders only;
  `wrangler.toml` and `.dev.vars` are git-ignored — keep it that way.

## Development

```bash
npm test        # node --test, mocks R2, no Cloudflare account needed
npm run dev     # local Worker via wrangler (needs wrangler.toml + .dev.vars)
```

## Pull requests

Keep PRs focused: one feature or fix per PR, with a short description of the
user-visible change. Update both READMEs (English and Chinese) when behavior
or setup steps change.
