# Nimbus Private Photo Cloud

Nimbus is a multi-user photo and video library. Each account has its own verified email/password or Google sign-in, sessions, storage connections, uploads, media index, and live updates. The web client uses a same-origin API, SQLite, encrypted provider tokens, OAuth, and provider-confirmed uploads. It contains no sample media or hard-coded account statistics.

## Local setup

1. Install Node.js 24 or later and run `npm install`.
2. Copy `.env.example` to `.env`. Configure Resend with a verified sender domain:

   ```sh
   RESEND_API_KEY=re_...
   EMAIL_FROM="Nimbus <noreply@your-verified-domain>"
   ```

   Set `APP_BASE_URL` to the address where users open Nimbus. Registration and password recovery require email delivery; the API does not fake successful delivery. Keep `TOKEN_ENCRYPTION_KEY` and SQLite backups private; losing the key makes saved provider tokens unusable.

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
- The allocation preview refreshes actual provider quota and rejects unavailable accounts, insufficient quota, unsupported file types, and files over the configured server/provider limit.
- Uploads are hashed locally in chunks and checked again by the server. Provider resumable/chunked upload APIs are used; file records appear only after the provider returns a file reference and a metadata/size verification succeeds.
- Upload jobs, destination choices, provider file IDs, checksums, and verified file records are persisted in SQLite. SSE updates upload state; the client also polls as a recovery path. Failed jobs can be retried one file at a time by selecting the original file and matching its checksum.
- Original downloads and previews are proxied through authenticated API routes. Provider URLs and OAuth tokens are not sent to the browser.
- `MAX_UPLOAD_BYTES` defaults to 500 MiB because every upload first traverses the application server. Increase it only after confirming the server, reverse proxy, disk, and hosting limits can safely support it.
- The browser must remain open while it sends the selected file to Nimbus. Safari can suspend uploads when backgrounded or closed; this application does not claim background execution after Safari is closed.

## Production and current limitations

This repository does not include OAuth client credentials, a deployed TLS endpoint, email credentials, or connected storage accounts. Consequently, Google sign-in and storage integrations cannot be exercised here and the production acceptance test has **not** been completed. Provider connection buttons remain unavailable until the server has the corresponding OAuth configuration and token-encryption key.

Before exposing this service, deploy it behind HTTPS, configure `NODE_ENV=production`, `APP_BASE_URL`, Resend and Google sign-in credentials, and (only when behind a trusted reverse proxy) `TRUST_PROXY=true`. Persist and protect `DATA_DIRECTORY`, configure upload limits at every proxy layer, and test account consent, quota refresh, uploads, downloads, and access control using real provider accounts.

Subscription billing (including Paystack), administrative tooling, legal documents, data export, and production deployment automation are not part of the current multi-user authentication milestone. Do not represent these as implemented or claim POPIA/legal compliance without an appropriate review.

Upload sessions at the cloud providers are used during a live transfer, but provider session URLs and source-file chunks are not retained for resuming a transfer after the application server itself restarts. Account disconnection, trash/restore, cross-provider moves, EXIF date extraction, generated thumbnails, and importing files that were not uploaded through Nimbus are not implemented yet. Do not treat this as a finished production cloud-storage service until those workflows and the real-account acceptance test are completed.

## Commands

```sh
npm run dev       # API and web client
npm run build     # Type-check and production client build
npm run lint
npm test          # Isolated API authentication/allocation tests
npm start         # Production API and built client
```
