# KomaShare

**Password-protected courseware and file sharing for teachers and small tutoring
businesses — self-hosted on Cloudflare Workers + R2, no server, runs on the
free tier.**

[中文说明](README.zh-CN.md)

You share one link and one viewer password with your students. They can browse
folders, download files, batch-download a selection as ZIP, and even peek
inside ZIP archives to grab a single file. You sign in with a separate admin
password to upload (including large files and whole folders), create folders,
and delete. The storage bucket itself stays private: every file is served
through the Worker only after the password check.

## Why

- **Built for courseware, not generic file sync.** Dual passwords
  (viewer read-only / admin manage), folder structure, ZIP preview — the
  things a small tutoring business actually needs when handing materials to
  students.
- **Effectively free.** One Worker + one R2 bucket. Cloudflare's free tier
  (100k Worker requests/day, 10 GB R2 storage, free egress) covers a small
  school comfortably. Check current limits on Cloudflare's pricing pages.
- **Zero dependencies, one file.** The whole app is `src/worker.js`. Read it
  in one sitting; there is no build step and nothing to supply-chain-audit.
- **Security-conscious by design.** See [Security notes](#security-notes).

## Features

- Viewer / admin dual-password sign-in, HMAC-signed session cookies
- Folder browsing with breadcrumbs, pagination for large folders
- Single download, batch download as a streamed ZIP (folder structure kept)
- ZIP preview: list entries and download one entry without the whole archive
  (store + deflate; GBK entry names from legacy Chinese Windows tools handled)
- Admin upload with progress: drag & drop, multi-file, whole-folder upload
  preserving paths, chunked multipart upload for large files with per-part
  retry and abort-on-failure cleanup
- Admin create-folder and single/batch/folder delete
- English / Chinese UI toggle, light & dark mode, mobile-friendly

## Quick deploy

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/YOUR_USERNAME/komashare)

> Replace `YOUR_USERNAME` with the GitHub account that hosts your fork.

After deploying, create an R2 bucket and set the three secrets below — the app
refuses to run until they exist (it fails closed, there is no default
password).

## Manual setup

Prerequisites: a Cloudflare account and Node.js 18+.

```bash
git clone https://github.com/YOUR_USERNAME/komashare.git
cd komashare

# 1. Create a private R2 bucket (keep public access and r2.dev OFF)
npx wrangler r2 bucket create your-bucket-name

# 2. Configure
cp wrangler.toml.example wrangler.toml
# edit wrangler.toml: set bucket_name, optionally your own domain

# 3. Set secrets (use long, different passwords; SESSION_SECRET random 32+ chars)
npx wrangler secret put VIEWER_PASSWORD
npx wrangler secret put ADMIN_PASSWORD
npx wrangler secret put SESSION_SECRET

# 4. Deploy
npx wrangler deploy
```

Open the deployed URL, sign in with the admin password, upload your materials,
then share the URL + viewer password with students.

Local development: `cp wrangler.toml.example wrangler.toml`, put dev secrets in
`.dev.vars` (git-ignored), then `npm run dev`. Tests: `npm test`.

## Security notes

- **Roles are enforced on the server for every API endpoint.** A viewer who
  calls the upload/delete APIs directly gets `403`; hiding buttons in the UI
  is not the security boundary.
- **Sessions** are HMAC-SHA256-signed cookies (`HttpOnly; Secure;
  SameSite=Lax`, 7-day expiry) carrying the role inside the signed payload.
  Tampering with the payload invalidates the signature.
- **Password comparison** hashes both sides with SHA-256 and compares digests
  in constant time, so neither length nor prefix leaks through timing.
- **Login rate limiting:** 10 failures from one IP within 10 minutes blocks
  that IP for 15 minutes (best-effort, per Worker isolate). For a hard
  guarantee, add a Cloudflare rate-limiting rule: *Security → WAF → Rate
  limiting rules*, match `POST /api/login`, e.g. 10 requests / 10 minutes per
  IP → block. Do this if your instance is public-facing.
- **CSRF:** state-changing requests must carry a custom header that cross-site
  forms cannot set, on top of `SameSite=Lax` cookies.
- **Path safety:** all file keys are validated (no `../`, no absolute paths,
  no backslashes or control characters) on every endpoint.
- **ZIP guards:** preview is capped by archive size, entry count, total
  expanded size, and per-entry compression ratio (zip-bomb guard). Batch ZIP
  download is capped by file count and total size.
- **Downloads** are always `Content-Disposition: attachment` with `nosniff`,
  so an uploaded HTML file cannot run script on your domain.
- **Keep the bucket private.** Do not enable public access or the r2.dev
  subdomain; files must only be reachable through the Worker.
- **Shared-password model limits:** anyone with the viewer password can
  forward it. Rotate it periodically, use a different admin password, and
  treat `SESSION_SECRET` like a password (rotating it signs everyone out).
  If you need per-student accounts or audit logs, this tool is not that —
  see the roadmap.

Found a vulnerability? See [SECURITY.md](SECURITY.md).

## Limits worth knowing

- Batch ZIP: max 500 files / 512 MB per download (streamed, store format).
- ZIP preview: archives up to 64 MB; single extracted entry up to 128 MB.
  ZIP64 and encrypted archives are not previewable (download them instead).
- Single-request upload: 100 MB; larger files automatically use chunked
  multipart upload from the UI.
- Free-tier quotas are Cloudflare's, not ours — heavy use may need a paid plan.

## Roadmap

- Per-student accounts / expiring share links
- Search across folders
- Download statistics for admins
- ZIP64 preview support

## Contributing

Issues and pull requests welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE) © Amancio Brick
