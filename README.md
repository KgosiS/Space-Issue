# Nimbus Private Photo Cloud

Nimbus is a private, single-owner photo and video library. The web client uses a same-origin API, SQLite job/media index, encrypted provider tokens, OAuth, and provider-confirmed uploads. It contains no sample media or hard-coded account statistics.

## Local setup

1. Install Node.js 24 or later and run `npm install`.
2. Copy `.env.example` to `.env`.
3. Generate an encryption key and provision the owner password in a private terminal:

   ```sh
   openssl rand -base64 32
   npm run auth:hash
   ```

   Set the outputs as `TOKEN_ENCRYPTION_KEY` and `OWNER_PASSWORD_HASH` in `.env`. The hash utility does not echo the password. Keep the encryption key and SQLite database backups private; losing the key makes saved provider tokens unusable.

4. Create OAuth applications for the providers you intend to use and set their client ID, secret, and callback URL in `.env`. Register these exact local callback URLs:
   - Google Drive: `http://localhost:8787/api/oauth/google/callback`
   - Microsoft OneDrive: `http://localhost:8787/api/oauth/onedrive/callback`
   - Dropbox: `http://localhost:8787/api/oauth/dropbox/callback`

   Enable Google Drive API and request the scopes shown in `server/providers.mjs`. For Microsoft, use a consumer-capable app registration with delegated `User.Read` and `Files.ReadWrite` permissions. For Dropbox, enable the account and file metadata/content scopes used in `server/providers.mjs`.

5. Run `npm run dev`. The Vite client is proxied to the API on port 8787. Sign in with the owner password, connect an account, and then sync its real quota before uploading.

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

This repository does not include OAuth client credentials, a deployed TLS endpoint, or connected storage accounts. Consequently, the provider integrations cannot be exercised here and the production acceptance test has **not** been completed. Provider connection buttons remain unavailable until the server has the corresponding OAuth configuration and token-encryption key.

Before exposing this service, deploy it behind HTTPS, configure `NODE_ENV=production` and (only when behind a trusted reverse proxy) `TRUST_PROXY=true`, persist and protect `DATA_DIRECTORY`, configure upload limits at every proxy layer, and test account consent, quota refresh, uploads, downloads, and access control using real provider accounts.

Upload sessions at the cloud providers are used during a live transfer, but provider session URLs and source-file chunks are not retained for resuming a transfer after the application server itself restarts. Account disconnection, trash/restore, cross-provider moves, EXIF date extraction, generated thumbnails, and importing files that were not uploaded through Nimbus are not implemented yet. Do not treat this as a finished production cloud-storage service until those workflows and the real-account acceptance test are completed.

## Commands

```sh
npm run dev       # API and web client
npm run build     # Type-check and production client build
npm run lint
npm test          # Isolated API authentication/allocation tests
npm start         # Production API and built client
```
