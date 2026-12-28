# GitHub App Setup Guide (Secondread PR Automation)

Secondread automates Pull Request security audits through a **GitHub App** with HMAC-verified webhooks, idempotent summary comments, inline review comments, and Check Runs.

## 1. Create the GitHub App

1. Go to **GitHub Settings → Developer settings → GitHub Apps → New GitHub App** (or your Organization's Developer settings).
2. Set:
   - **GitHub App name**: e.g. `secondread-audit` (or your org name).
   - **Homepage URL**: your deployed Secondread URL.
   - **Webhook URL**: `https://<your-public-host>/api/webhooks/github`
   - **Webhook secret**: generate a strong random secret (`openssl rand -hex 32`).
   - **Active**: checked.

## 2. Required Repository Permissions

Grant **only** the minimal permissions needed:

| Permission | Access | Why |
| --- | --- | --- |
| **Pull requests** | Read & write | Fetch PR changed files/diffs and post/update the summary comment & inline review comments |
| **Checks** | Read & write | Report `in_progress`, `success`, `neutral`, or `action_required` Check Runs on each commit |
| **Contents** | Read-only | Fetch changed files and repo rule files (`AGENTS.md`, `CLAUDE.md`, `.auditrules.yaml`) at `head_sha` |
| **Metadata** | Read-only | Required by GitHub for repository identification |

## 3. Subscribe to Webhook Events

Enable these events:

- `pull_request` (handles `opened`, `synchronize`, `reopened`, and `ready_for_review`; draft PRs are skipped unless `GITHUB_SCAN_DRAFTS=true`)
- `installation`
- `installation_repositories`

## 4. Generate a Private Key & Configure `.env`

1. Under **Private keys**, click **Generate a private key** (downloads a `.pem` file).
2. Add the variables below to `.env` on your server (never commit `.env` or `.pem` files):

```env
GITHUB_APP_ID=123456
GITHUB_WEBHOOK_SECRET=your_random_webhook_secret
# Convert the .pem file into a single line with escaped \n newlines:
GITHUB_PRIVATE_KEY="-----BEGIN RSA PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----\n"
# Optional: set to true to also scan draft PRs
GITHUB_SCAN_DRAFTS=false
```

To format the `.pem` key on one line (PowerShell):

```powershell
(Get-Content -Raw .\your-app.private-key.pem) -replace "`r?`n", '\n'
```

## 5. Run the Supabase / Postgres Migration (if using Postgres)

Apply [0005_github_app_pr_automation.sql](supabase/migrations/0005_github_app_pr_automation.sql) to create `github_installations`, `pr_audit_runs` (with unique `(repo_full_name, pr_number, head_sha)`), and `pr_inline_comments`. When running with the embedded SQLite store, these tables are created automatically on startup.

## 6. Local Webhook Testing (`smee.io` or `ngrok`)

### Option A — smee.io (recommended for dev)

1. Visit https://smee.io and click **Start a new channel**.
2. Set the GitHub App's **Webhook URL** to your smee channel URL.
3. Start Secondread's engine:
   ```bash
   npm run server:start
   ```
4. Forward webhooks to your local endpoint:
   ```bash
   npx smee-client --url https://smee.io/<your-channel> --target http://127.0.0.1:4174/api/webhooks/github
   ```

### Option B — ngrok

```bash
ngrok http 4174
```

Set the GitHub App's **Webhook URL** to `https://<subdomain>.ngrok-free.app/api/webhooks/github`.

## 7. Install & Verify

1. Install the GitHub App on a test repository.
2. Open a Pull Request modifying a code file.
3. Verify:
   - `POST /api/webhooks/github` returns `202 Accepted` within 3 seconds.
   - A **Secondread Security Audit** Check Run appears on the PR.
   - One summary comment is posted with the **Merge Risk Score** badge, **Blast Radius**, **Semantic Stack** grouping, and collapsible **Prompt for AI Agents** blocks.
   - Pushing a new commit **updates that same summary comment in place** rather than posting a duplicate.
   - `GET /api/github/runs` and `GET /api/github/installations` reflect the live DB rows.
   - Sending a request with an invalid `X-Hub-Signature-256` returns `401 Unauthorized`.

## Security Notes

- Every webhook delivery is verified with HMAC SHA-256 (`X-Hub-Signature-256`) using `crypto.timingSafeEqual` on the **exact raw request bytes** before JSON parsing.
- If `GITHUB_WEBHOOK_SECRET` is unset, the webhook endpoint fails closed with `503`.
- Lockfiles, `node_modules/`, `dist/`, `build/`, binaries, minified assets, and files over 500 KB are never scanned.
- Unchanged files are never re-scanned on PRs, and duplicate `(repo_full_name, pr_number, head_sha)` deliveries are deduplicated at the DB layer.
