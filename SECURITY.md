# Security Policy

## Reporting a vulnerability

Please do **not** open a public issue for security problems. Use GitHub's
private vulnerability reporting on this repository (Security tab → Report a
vulnerability), or contact the maintainer through the email on their GitHub
profile.

Include: what you found, how to reproduce it, and the impact you believe it
has. We aim to acknowledge reports within a few days.

## Scope

In scope: authentication/session handling, role enforcement, path validation,
ZIP parsing/extraction, upload handling, and anything that lets a viewer (or
an unauthenticated visitor) read, write, or delete files they should not.

Out of scope: the shared-password model itself (a viewer forwarding the
viewer password is a known, documented limitation), Cloudflare platform
issues, and misconfigurations described as unsafe in the README (e.g.
enabling public access on the R2 bucket, reusing the viewer password as the
admin password).

## Supported versions

Only the latest release on the `main` branch is supported.
