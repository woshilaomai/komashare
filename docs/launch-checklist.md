# Launch checklist (do later — nothing here is executed yet)

## Before publishing

- [ ] Re-run `npm test`; confirm all green.
- [ ] Grep the tree for personal data: real domains, bucket names, account
      IDs, emails, passwords. Only placeholders (`your-bucket-name`,
      `your-domain.example.com`, `YOUR_USERNAME`) may remain.
- [ ] Decide final repo name/owner; replace `YOUR_USERNAME` in both READMEs
      (clone URL + deploy button).
- [ ] Add screenshots/GIF of login, file list, ZIP preview to README.
- [ ] Tag `v0.1.0`; write release notes.

## Publish

- [ ] Create the **public** GitHub repo; push `main`.
- [ ] Enable private vulnerability reporting (Settings → Security).
- [ ] Add repo topics: `cloudflare-workers`, `r2`, `file-sharing`,
      `courseware`, `self-hosted`, `tutoring`.
- [ ] Verify the Deploy to Cloudflare button works from a clean account:
      it should provision the Worker; then set bucket + 3 secrets and log in.

## Demo instance

- [ ] Deploy a demo on a throwaway subdomain with **sample files only**
      (no real courseware), a public viewer password in the README, and a
      strong admin password kept private.
- [ ] Add the Cloudflare rate-limiting rule for `POST /api/login` on the demo.
- [ ] Schedule a periodic reset of demo content (manual is fine at first).

## Promotion & maintenance signals

- [ ] Post on X (Chinese + English versions): problem, demo link, deploy button.
- [ ] Share in teacher/tutoring and indie-dev communities where self-hosting
      is on-topic; answer questions, file follow-up issues from feedback.
- [ ] Ship small releases on a cadence (roadmap items, fixes); respond to
      issues/PRs promptly — visible maintenance is the point.
- [ ] Track real signals: stars, forks, deploy-button usage, issues from
      actual deployers. No bought/fake stars — ever.

## Applying to Codex for Open Source (only when signals are real)

- [ ] Wait until there is meaningful usage (deployments, downloads, issues
      from real users) and a visible maintenance history.
- [ ] Draft the ≤500-character "why does this repository qualify" text from
      real numbers (stars, deployments, who uses it).
- [ ] Apply at the official form with the ChatGPT-account email, public
      GitHub profile, and this repo's URL; role: primary maintainer.
