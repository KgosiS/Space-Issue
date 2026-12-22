# Nimbus Private Photo Cloud

Nimbus is a multi-user photo and video library. The Cloudflare R0 beta is invite-only and Google-sign-in-only; the existing Express development backend retains its separate email/password flow. Accounts have tenant-scoped sessions, storage connections, uploads, media metadata, and live updates. The web client uses a same-origin API, encrypted provider tokens, OAuth, and provider-confirmed uploads.

## Local setup

1. Install Node.js 24 or later and run `npm install`.
2. Copy `.env.example` to `.env` for the existing Express backend. Its production startup currently requires Resend for registration and recovery email:

   ```sh
   RESEND_API_KEY=re_...
   EMAIL_FROM="Nimbus <noreply@your-verified-domain>"
   ```

   Set `APP_BASE_URL` to the address where users open Nimbus. The Express backend does not fake successful delivery. This Resend configuration is not required by the Cloudflare Worker. Keep `TOKEN_ENCRYPTION_KEY` and SQLite backups private; losing the key makes saved provider tokens unusable.

3. Configure Google sign-in in a Google OAuth client. Add this callback URL and set `GOOGLE_AUTH_CLIENT_ID`, `GOOGLE_AUTH_CLIENT_SECRET`, and `GOOGLE_AUTH_REDIRECT_URI`:

   - `http://localhost:8787/api/auth/google/callback`

   Google sign-in requests only the OpenID Connect `openid email profile` scopes. Existing password accounts are not automatically linked by email; account linking must be explicitly authenticated.

4. Create OAuth applications for the storage providers you intend to use and set their client ID, secret, and callback URL in `.env`. Register these exact local callback URLs:
   - Google Drive: `http://localhost:8787/api/oauth/google/callback`
   - Microsoft OneDrive: `http://localhost:8787/api/oauth/onedrive/callback`
   - Dropbox: `http://localhost:8787/api/oauth/dropbox/callback`

   Enable Google Drive API and request the scopes shown in `server/providers.mjs`. For Microsoft, use a consumer-capable app registration with delegated `User.Read` and `Files.ReadWrite` permissions. For Dropbox, enable the account and file metadata/content scopes used in `server/providers.mjs`.

5. Run `npm run dev`. The Vite client is proxied to the API on port 8787. Create an account and verify the email link, or continue with Google. Then connect a storage account and sync its real quota before uploading.

For an existing single-owner database, back it up before migration and set `OWNER_EMAIL` plus the existing `OWNER_PASSWORD_HASH` for one startup. These legacy variables are only used to assign existing rows to the migrated owner; they are not the new sign-in configuration. `npm run auth:hash` prompts for a password without echoing it and can generate a legacy hash if needed.

## Runtime behavior

- Provider connections and OAuth refresh tokens are stored in SQLite; token data is encrypted with AES-256-GCM.
- Login uses a provisioned scrypt password hash, rate limiting, HTTP-only `SameSite=Strict` session cookies, CSRF checks, and a 12-hour session.
- Selected images and videos show local previews and total selected size against the default destination's verified free space. The allocation preview rejects unavailable quotas and insufficient space, and the API rechecks capacity when a batch is created.
- Uploads are hashed locally in chunks and checked again by the server. Provider resumable/chunked upload APIs are used; file records appear only after the provider returns a file reference and a metadata/size verification succeeds.
- Upload jobs, destination choices, provider file IDs, checksums, and verified file records are persisted in SQLite. SSE updates upload state; the client also polls as a recovery path. Failed jobs can be retried one file at a time by selecting the original file and matching its checksum.
- Original downloads and previews are proxied through authenticated API routes. Provider URLs and OAuth tokens are not sent to the browser.
- `MAX_UPLOAD_BYTES` defaults to 500 MiB because every upload first traverses the application server. Increase it only after confirming the server, reverse proxy, disk, and hosting limits can safely support it.
- The browser must remain open while it sends the selected file to Nimbus. Safari can suspend uploads when backgrounded or closed; this application does not claim background execution after Safari is closed.

## Production and current limitations

This repository does not include OAuth client credentials, a deployed TLS endpoint, email credentials, or connected storage accounts. Consequently, Google sign-in and storage integrations cannot be exercised here and the production acceptance test has **not** been completed. Provider connection buttons remain unavailable until the server has the corresponding OAuth configuration and token-encryption key.

Before exposing this service, deploy it behind HTTPS, configure `NODE_ENV=production`, `APP_BASE_URL`, Resend and Google sign-in credentials, and (only when behind a trusted reverse proxy) `TRUST_PROXY=true`. Persist and protect `DATA_DIRECTORY`, configure upload limits at every proxy layer, and test account consent, quota refresh, uploads, downloads, and access control using real provider accounts.

Subscription billing (including Paystack), administrative tooling, legal documents, and production deployment automation are not implemented. Do not claim POPIA/legal compliance without an appropriate review.

The Cloudflare Worker upload path uses provider upload sessions and saves encrypted session capabilities plus metadata in D1; it never receives media bytes. Resuming after a refresh requires reselecting the original file and matching its local checksum. Mobile browsers may suspend uploads in the background. The retained Express fallback still uses its existing server-proxied upload path and is not the direct-upload architecture. Trash/restore, cross-provider moves, EXIF date extraction, generated thumbnails, and importing files that were not uploaded through Nimbus are not implemented. Real provider/browser acceptance tests remain outstanding.

## Cloudflare authentication migration (Stage 3)

The existing Express backend and its local functionality remain available through `npm run dev`. The Worker implements D1-backed authentication, sessions, CSRF validation, provider connections, account management, tenant-scoped upload jobs, and direct-upload coordination. No production data has been imported.

The Pages Function at `functions/api/[[path]].js` forwards only `/api/*` to the Worker through the `API` Service Binding. Pages continues to serve Vite assets and frontend routes. This is same-origin routing for API coordination; browser uploads and previews connect directly to provider URLs and therefore depend on provider/browser CORS and link behavior. No production data has been imported.

### Local Cloudflare development

Install dependencies and apply the schema to Wrangler's local D1 database (not a Cloudflare account):

```sh
npm install
npm run d1:migrate:local
```

In one terminal, start the local Worker:

```sh
npm run dev:cloudflare
```

In another terminal, build the Pages assets and start the local Pages preview:

```sh
npm run build
npm run preview:pages
```

The Pages preview listens on `http://localhost:8790` and binds its `API` service to the local Worker named `tlotlang-private-cloud-api`. Check the frontend and API through that same origin:

```sh
curl -i http://localhost:8790/
curl -i http://localhost:8790/api/health
curl -i http://localhost:8790/api/not-implemented
```

Worker-local variables and secrets can be supplied in the ignored `.dev.vars` file at the repository root; the Worker does not load the Express `.env` file. Do not commit `.dev.vars` or put credentials in the Vite frontend. For OAuth through the local Pages preview, use `http://localhost:8790` as the callback origin and set `APP_BASE_URL=http://localhost:8790`. The configured provider redirect URI must exactly match the path for that provider. `http://localhost:8788` is the Worker-only origin and is not the callback origin when requests go through Pages.

Wrangler runs in local mode and stores the ordinary development database under the ignored `.wrangler/state` directory. `npm run test:cloudflare` instead creates disposable local databases, applies migrations there, runs authentication, provider, direct-upload, integrity, and importer tests, then removes the temporary databases. It does not use or alter the ordinary local D1 data.

### Cloudflare configuration

- `wrangler.jsonc` is the standard root Pages configuration. It configures the `dist` output and the `API` Service Binding to the Worker named `tlotlang-private-cloud-api`.
- `wrangler.worker.jsonc` configures the API Worker, D1 binding `DB`, and D1 migrations. Local Worker and migration scripts explicitly use this file.
- `functions/api/[[path]].js` is the Pages API proxy. It forwards Worker responses and returns JSON `502`/`503` errors if the service binding cannot be used.
- The Worker health endpoint runs `SELECT 1 AS ok` through D1. It reports `database: connected` only after a successful result; missing bindings, query errors, and unexpected results return `503` without disclosing database details.
- `migrations/0001_initial.sql` prepares the application schema; `migrations/0002_auth_rate_limits.sql` adds D1-backed rate limits; `migrations/0003_provider_preferences.sql` adds tenant-owned upload-destination preferences; `migrations/0004_direct_upload_sessions.sql` adds encrypted upload-session state to metadata-only jobs; `migrations/0005_password_recovery_codes.sql` adds one-time password recovery-code hashes.
- The R0 beta defaults to `AUTH_MODE=google-only-beta`; password registration, email verification, password login/reset/recovery, and recovery-code endpoints are blocked before password hashing or verification runs. The existing PBKDF2 and legacy Scrypt implementations and work factors are unchanged. Session cookies are HTTP-only, `SameSite=Lax`, `Secure` on HTTPS, and 12-hour; D1 stores only a SHA-256 session-token hash. Protected reads scope by the authenticated user ID.
- Sensitive authenticated operations use a shared D1 counter keyed by the route and session-token hash; unauthenticated attempts are keyed by client IP. Daily scheduled cleanup removes stale counters and expired authentication/OAuth state. This is a baseline abuse control, not a substitute for a broader abuse-monitoring system.
- The R0 beta permits only the two exact approved, verified Google email identities in the server-side `BETA_EMAIL_ALLOWLIST`. The allowlist is never returned by health or bootstrap responses. Password recovery and recovery codes are disabled in this mode.
- The Account & data page streams a tenant-scoped NDJSON export of profile, provider-account, media, batch, and upload metadata. It excludes password hashes, sessions, provider tokens, and temporary upload-session URLs; actual media files are not included. Deletion requires a session created within the prior ten minutes, CSRF validation, and exact email confirmation. It deletes Tlotlang rows through D1 cascades but never deletes files in connected provider accounts; retained backups are not immediately rewritten.
- The daily Worker cron clears expired provider upload-session capabilities and marks unfinished jobs failed, while retaining provider files and account credentials. Users can reselect the original file to retry; expiry cleanup does not silently choose another provider.
- `public/_headers` applies the static Pages CSP, HSTS, frame, MIME, and referrer policies. The API Worker and Pages Function attach restrictive API response headers. This policy allows the origins used by the direct-upload client but does not establish that the providers' CORS policies work in real browsers.
- Vite builds Pages assets into `dist`. For a Cloudflare Pages Git project, use build command `npm run build` and output directory `dist`.

The checked-in D1 ID in `wrangler.worker.jsonc` is a local-development placeholder. Do not deploy it. No Cloudflare account credentials, bindings, or production configuration are included in these files.

Configure Worker authentication using Cloudflare environment settings (not `.env`):

| Purpose | Cloudflare setting |
| --- | --- |
| D1 binding | `DB` |
| Beta auth mode | Variable `AUTH_MODE=google-only-beta` (password routes also default to disabled unless explicitly set to `email-password`) |
| Google sign-in | Variable `GOOGLE_AUTH_CLIENT_ID`; secret `GOOGLE_AUTH_CLIENT_SECRET`; variable `GOOGLE_AUTH_REDIRECT_URI` |
| Google Drive storage | Variable `GOOGLE_CLIENT_ID`; secret `GOOGLE_CLIENT_SECRET`; variable `GOOGLE_REDIRECT_URI` |
| Invite allowlist | Secret `BETA_EMAIL_ALLOWLIST`; must contain exactly the two approved emails, comma-separated |
| App URL | Variable `APP_BASE_URL` |
| Optional email delivery | Service Binding `EMAIL_DELIVERY` |
| Provider-token encryption/decryption | Secret `TOKEN_ENCRYPTION_KEY` |
| Google Drive | Variable `GOOGLE_CLIENT_ID`; secret `GOOGLE_CLIENT_SECRET`; variable `GOOGLE_REDIRECT_URI` |
| Microsoft OneDrive | Variable `MICROSOFT_CLIENT_ID`; secret `MICROSOFT_CLIENT_SECRET`; variable `MICROSOFT_REDIRECT_URI` |
| Dropbox | Variable `DROPBOX_CLIENT_ID`; secret `DROPBOX_CLIENT_SECRET`; variable `DROPBOX_REDIRECT_URI` |

Google SSO uses a one-time state and nonce, a callback-scoped HTTP-only cookie, and Google signature/claim validation for issuer, audience, expiry, nonce, and verified email. Beta access is rejected unless the verified email exactly matches the configured allowlist. Existing password accounts are not automatically linked to Google by matching email.

#### R0 invite-only Google beta OAuth setup

The Pages project in `wrangler.jsonc` is named `tlotlang-private-cloud-pages`; its expected Pages origin is `https://tlotlang-private-cloud-pages.pages.dev`. The Worker config uses that origin for post-login redirects and both Google callbacks. Confirm the Pages project receives this exact address before registering callbacks; if Cloudflare assigns a different address, update the Worker variables and Google Console entries together before deployment.

In Google Cloud Console:

1. Select the intended Google Cloud project and enable **Google Drive API**. Do not enable billing if Google prompts for it; stop instead.
2. Open **Google Auth Platform → Branding** and set the application name, support email, and developer contact email.
3. Under **Audience**, choose **External** and keep the publishing status **Testing**. Add only the two approved Gmail addresses as test users:
   - `ramatlotlogalaletsang@gmail.com`
   - `sebakokgosi@gmail.com`
4. Under **Data Access**, add the scopes used by the implementation:
   - Sign-in: `openid`, `email`, `profile`
   - Google Drive connection and indexing: `https://www.googleapis.com/auth/drive.file`, `https://www.googleapis.com/auth/drive.metadata.readonly`, `https://www.googleapis.com/auth/userinfo.email`
5. Under **Clients**, create a **Web application** OAuth client and add these exact **Authorized redirect URIs** (no wildcards or trailing slash):
   - Google sign-in: `https://tlotlang-private-cloud-pages.pages.dev/api/auth/google/callback`
   - Google Drive storage connection: `https://tlotlang-private-cloud-pages.pages.dev/api/oauth/google/callback`
   The implementation uses server-side redirects; no JavaScript origin is required for these flows.

The same Web application client ID/secret can be assigned to both sign-in and Drive settings; the implementation requests their scopes in separate flows. Set client IDs as Worker variables and client secrets as Worker secrets. Google Drive indexing requests `drive.metadata.readonly` so it can list existing photo/video files and folder names; each user must reconnect Drive and approve the expanded scope. With an External app in Testing, [Google documents that refresh tokens for the Drive scopes expire after seven days](https://developers.google.com/identity/protocols/oauth2#expiration); beta users may need to reconnect Drive weekly. Google may also display its unverified-app warning until the OAuth app completes applicable verification. Do not claim sign-in or Drive uploads work until a real login and browser upload are tested.

#### Microsoft OneDrive and Dropbox OAuth setup

- **Microsoft OneDrive:** Register an app that supports personal Microsoft accounts (for example, **Accounts in any organizational directory and personal Microsoft accounts**), add the production callback `https://tlotlang-private-cloud-pages.pages.dev/api/oauth/onedrive/callback` as a Web redirect URI, and grant delegated `User.Read` and `Files.ReadWrite` permissions. The flow uses Microsoft's `common` authority and requests `offline_access` for refresh tokens.
- **Dropbox:** Create a scoped-access **App Folder** app, add `https://tlotlang-private-cloud-pages.pages.dev/api/oauth/dropbox/callback` as its OAuth redirect URI, and enable `account_info.read`, `files.metadata.read`, `files.content.read`, and `files.content.write`. App Folder access limits listing, preview, upload, and delete operations to the app's folder.

Set each app's client ID in `wrangler.worker.jsonc` and client secret as a Worker secret. Keep the corresponding callback URI in `wrangler.worker.jsonc` and the provider console identical. After configuration, connect a dedicated test account and verify sync, upload, preview/download, and disconnect before relying on the integration.

Required Worker secrets for the beta are `GOOGLE_AUTH_CLIENT_SECRET`, `BETA_EMAIL_ALLOWLIST`, and `TOKEN_ENCRYPTION_KEY`; each connected storage provider additionally requires its client secret. Set the allowlist secret to exactly `ramatlotlogalaletsang@gmail.com,sebakokgosi@gmail.com`. The allowlist and all client secrets stay server-side; never add them to Vite variables, frontend code, or `.env.example`.

The encryption key for `TOKEN_ENCRYPTION_KEY` must be a base64 encoding of 32 random bytes. Generate it locally and add it only after the API Worker exists:

```sh
./node_modules/.bin/wrangler secret put TOKEN_ENCRYPTION_KEY --config wrangler.worker.jsonc < /path/to/private-key-file
```

Use the same secure stdin pattern for the other Worker secrets. Do not paste secret values into chat or command arguments. OneDrive and Dropbox become connectable after their client IDs are set as Worker variables and their client secrets are stored as Worker secrets. Their production callback URIs are listed below.

### Cloud storage connections (Stage 4)

The Worker supports Google Drive, Microsoft OneDrive, and Dropbox connections for each tenant. Provider OAuth start requires the authenticated session and CSRF token; callbacks verify the one-time hashed state, its provider and user ownership, expiry, callback origin, and the callback-scoped HTTP-only cookie. Provider identities are linked only to the authenticated Tlotlang user that started the flow. Access and refresh tokens are encrypted in D1 using the existing AES-256-GCM `iv.tag.ciphertext` format and the unchanged 32-byte base64 `TOKEN_ENCRYPTION_KEY`. Refresh-token rotation is saved; when a provider omits a replacement, the existing refresh token is preserved. Refresh revocation marks the account `reconnect_required`. The settings page reports provider-returned account status and provides tenant-scoped disconnect and default-destination controls. Disconnect and account deletion remove local credentials/metadata but do not revoke the provider's separate authorization grant; customers must remove Tlotlang from the provider account's security settings to revoke it.

The account sync also indexes provider photo/video metadata and folder paths without copying media bytes. Google uses Drive changes tokens, OneDrive uses drive delta links, and Dropbox uses list-folder cursors; each sync request processes one provider page and resumes from its saved cursor. Only images, videos, and folder metadata are indexed. Files remain in the connected provider and use provider-issued download links. Google indexing requires the additional `drive.metadata.readonly` scope; reconnect Google Drive after deploying it. OneDrive uses delegated `Files.ReadWrite` (plus `User.Read` and `offline_access`). Dropbox uses `account_info.read`, `files.metadata.read`, `files.content.read`, and `files.content.write`. Provider folder paths are searchable/filterable in the Library. Sync runs when a signed-in browser opens and then every five minutes; multiple users/devices remain isolated by account.

The old unpersisted `/api/uploads/direct-session` endpoint has been retired. The Worker upload path creates tenant-scoped D1 upload jobs, encrypts resumable capability/session state, and exposes authenticated `session`, `chunk`, `progress`, `complete`, `verify`, and `cancel` actions. Google uses resumable PUT chunks and OneDrive uses 10 MiB fragments (multiples of 320 KiB and below its 60 MiB per-request maximum), both directly from the browser to the provider without exposing OAuth bearer tokens. Dropbox sends bounded 8 MiB chunks through the same-origin Worker, which forwards them using the server-side token; the token and Dropbox upload-session ID remain encrypted/server-side. The Worker does not persist media bytes. It verifies provider-reported file ID, name, and size before saving the media record, and stores provider integrity metadata when available. The SHA-256 checksum is calculated in the browser and is clearly separate from provider-reported integrity data.

Dropbox uploads are proxied through the Worker in chunks of at most 8 MiB; this avoids exposing Dropbox bearer tokens or upload-session IDs to browser code. The Worker enforces account ownership, CSRF, chunk ranges, and provider-confirmed offsets. Dropbox upload-session state is encrypted and media bytes are not retained by the application. Provider/browser behavior still requires a real upload test after OAuth credentials are configured. Google Drive and OneDrive browser CORS have not been verified.

Upload progress reflects browser byte transfer while a chunk is in flight and is persisted only after provider responses confirm accepted chunks. After refresh, users must reselect the exact original file; the app checks its name, size, and locally computed checksum before resuming when the provider session remains valid. Browsers cannot guarantee background uploads. Cancellation stops the active browser request and marks the D1 job cancelled; some provider-side sessions may remain until their provider expiry. OneDrive issues provider download URLs; Google Drive uses its `webContentLink`, which may require the user's Google session and has no expiry exposed by the API. Preview/download behavior must be validated in real browsers.

Media removal distinguishes removing only Nimbus/Tlotlang metadata (provider file remains untouched) from provider deletion plus metadata removal. Provider deletion is destructive and requires a separate confirmation. Worker `/api/media/:id/content` and `/download` never proxy content; they return `410` and clients use provider-issued links instead.

OneDrive and Dropbox callback URIs must use the same Pages application origin:

- `https://<your-pages-host>/api/oauth/onedrive/callback`
- `https://<your-pages-host>/api/oauth/dropbox/callback`

Set the corresponding `*_CLIENT_ID` and `*_REDIRECT_URI` Worker variables and `*_CLIENT_SECRET` Worker secrets from the Cloudflare configuration table. Use Worker secrets for client secrets and `TOKEN_ENCRYPTION_KEY`; never place them in frontend variables or browser storage. Local OAuth can use `http://localhost` callback URLs. `APP_BASE_URL` controls the post-consent redirect. Do not set real client secrets in this repository.

The Worker stores account, upload-job, session-capability, and media metadata only. It temporarily receives and forwards Dropbox chunks without persisting them; it does not use D1, Pages, or R2 for customer media. The Express provider and upload implementation remains intact as a fallback.

Cloudflare documents a [10 ms CPU limit per request on the Workers Free plan](https://developers.cloudflare.com/workers/platform/limits/). Stage 6.8.2 measured 100,000-iteration PBKDF2-HMAC-SHA-256 at 15–19 ms Cloudflare CPU in five live trials; all returned successfully, but every run exceeded the published limit. Stage 6.8.1 found that the current Workers Web Crypto runtime rejects the unchanged 600,000-iteration PBKDF2 setting. Do not reduce password-hashing work factors; password auth stays disabled in the R0 beta.

The R0 Google-only beta does not require email delivery: password registration, email verification, password login/reset/recovery, and recovery-code endpoints are blocked, regardless of whether an email binding exists. The Worker does not require Resend or another paid provider, and no email sender is included or claimed to work by default.

### Local backup and restore rehearsal

The Cloudflare Free account does not provide an independent off-site backup in this repository. D1 Time Travel is useful for short-window recovery, but it is not an independent backup. Run the disposable local export/restore rehearsal as part of `npm run test:cloudflare`; it uses temporary local D1 databases, confirms exact preservation of encrypted provider-token ciphertext, and runs a foreign-key check. It never uses remote D1.

For a future, explicitly approved production backup, use a restricted local directory and encrypt the exported SQL before transferring or retaining it. The SQL contains personal metadata and encrypted provider credentials:

```sh
umask 077
mkdir -p "$HOME/private-d1-backups"
npx wrangler d1 export tlotlang-private-cloud --config wrangler.worker.jsonc --remote --output "$HOME/private-d1-backups/tlotlang-backup.sql"
```

Encrypt the SQL with an organization-controlled, separately backed-up key (for example, `age` with an offline recipient), verify the encrypted backup by restoring a copy to a disposable database, and remove the plaintext copy using the organization's secure-media handling procedure. Never store the D1 export and its decryption key together. Preserve the existing `TOKEN_ENCRYPTION_KEY` separately and unchanged: restoring encrypted provider-token ciphertext without that exact key makes the saved provider credentials unusable. Account deletion removes live D1 rows but does not remove historical backups; document a retention window and expire backups accordingly. Do not run a remote export or restore until an operator has approved the environment and destination.

### SQLite-to-D1 import safety

[`scripts/import-sqlite-to-d1.mjs`](/workspaces/Space-Issue/scripts/import-sqlite-to-d1.mjs) is a repeatable **local-only** importer. It requires an explicit SQLite source and isolated Wrangler persistence directory, reads the source in read-only mode, preflights target key conflicts and duplicate active upload checksums, inserts missing rows without overwriting existing rows, and verifies the result. A duplicate active checksum aborts before target writes; review and reconcile only a disposable source copy before retrying. It migrates stable users, Google identity mappings, verification/reset token hashes, sessions, storage accounts, batches, jobs, and media. It deliberately omits transient Google and storage OAuth states; users must restart those authorization flows.

Before any future import, make a consistent disposable SQLite backup and test it first. For legacy single-owner databases, the existing Express startup migration assigns unowned account/media rows to the configured legacy owner and removes unowned sessions/OAuth state. The importer refuses missing ownership and foreign-key violations; it does not infer owners or alter the SQLite source. Use the existing migration only on a disposable copy with `OWNER_EMAIL` and `OWNER_PASSWORD_HASH` configured.

Before applying the direct-upload migration to any D1 database that may already contain upload jobs, run this read-only preflight and require a result of `0`. Do not automatically delete or merge conflicting jobs:

`npm run d1:migrate:local` runs the equivalent check against its local D1 database before applying migrations. A conflict aborts before Wrangler migration execution; inspect and reconcile only a disposable copy. For any future remote migration, run the read-only query below after the migration is separately approved.

```sql
SELECT COUNT(*) AS duplicate_active_groups
FROM (
  SELECT user_id, checksum
  FROM upload_jobs
  WHERE status IN ('Preparing', 'Uploading', 'Verifying')
  GROUP BY user_id, checksum
  HAVING COUNT(*) > 1
);
```

The importer copies existing user, account, job, and media IDs, password hashes, session/token hashes, and `accounts.token_data` byte-for-byte. It does not decrypt provider credentials. Future provider support must use the exact same 32-byte base64 `TOKEN_ENCRYPTION_KEY` used to encrypt those AES-256-GCM values; changing or losing that key makes them unusable. No production SQLite database was imported, and this importer cannot target remote D1.

Example using a disposable source copy and a separate local D1 directory:

```sh
npx wrangler d1 migrations apply tlotlang-private-cloud --config wrangler.worker.jsonc --local --persist-to /tmp/tlotlang-auth-import
node scripts/import-sqlite-to-d1.mjs --source /path/to/disposable-copy.sqlite --persist-to /tmp/tlotlang-auth-import
```

Never use real credentials in examples or commit secret values. Use Cloudflare secret commands or the dashboard for secrets. Do not deploy the placeholder D1 ID.

## Commands

```sh
npm run dev       # API and web client
npm run dev:cloudflare # Local-only Worker on port 8788
npm run build     # Type-check and production client build
npm run lint
npm test          # Isolated API authentication/allocation tests
npm run test:cloudflare # Worker auth, D1 integrity, and disposable importer tests
npm start         # Production API and built client
```
