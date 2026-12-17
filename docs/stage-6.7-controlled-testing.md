# Stage 6.7 — Controlled Live Testing Preparation

This document prepares an isolated test environment. It does not authorize or perform remote resource creation, deployment, remote migrations, production export, or live provider testing.

## 1. Environment inventory

### Repository configuration

| Area | Checked-in configuration | Current status |
|---|---|---|
| Pages | `wrangler.jsonc`; build output `dist`; API Service Binding `API` | Static configuration only; no Pages project or deployment was verified |
| API Worker | `wrangler.worker.jsonc`; entrypoint `cloudflare/worker.js`; `workers_dev` enabled | Contains the existing application Worker configuration; no deployment was performed |
| D1 | Worker binding `DB`; database name `tlotlang-private-cloud`; checked-in database ID is the all-zero local-development placeholder | No usable remote database ID is configured in this file |
| Service bindings | Pages `API` binds to Worker `tlotlang-private-cloud-api` | No email service binding is configured |
| Cron | `37 3 * * *` daily Worker cleanup | Defined in config; remote activation was not verified |
| Pages variables | None in `wrangler.jsonc` | Dashboard-side Pages variables were not inspected |
| Local variable files | `.env` exists; `.dev.vars` is absent; `.env.example` exists | Values were not read or reported |

`wrangler.worker.jsonc` and `wrangler.jsonc` are checked-in configuration, not proof of existing Cloudflare resources. Dashboard settings, account limits, real resource IDs, and deployed environments have not been inspected.

### Required runtime configuration

Names below come from the example/configuration files; no values are shown.

| Purpose | Worker name | Type |
|---|---|---|
| D1 | `DB` | D1 binding |
| App origin | `APP_BASE_URL` | Variable |
| Provider-token encryption | `TOKEN_ENCRYPTION_KEY` | Secret; dedicated test key must differ from production |
| Google Drive OAuth | `GOOGLE_CLIENT_ID`, `GOOGLE_REDIRECT_URI` | Variables |
| Google Drive OAuth | `GOOGLE_CLIENT_SECRET` | Secret |
| OneDrive OAuth | `MICROSOFT_CLIENT_ID`, `MICROSOFT_REDIRECT_URI` | Variables |
| OneDrive OAuth | `MICROSOFT_CLIENT_SECRET` | Secret |
| Dropbox OAuth | `DROPBOX_CLIENT_ID`, `DROPBOX_REDIRECT_URI` | Variables |
| Dropbox OAuth | `DROPBOX_CLIENT_SECRET` | Secret |
| Google sign-in (optional) | `GOOGLE_AUTH_CLIENT_ID`, `GOOGLE_AUTH_REDIRECT_URI` | Variables |
| Google sign-in (optional) | `GOOGLE_AUTH_CLIENT_SECRET` | Secret |
| Email (optional) | `EMAIL_DELIVERY` | Service Binding |

The Cloudflare Worker does not consume the Express `.env` configuration as its production settings. Do not copy `.env` into a test deployment or use production OAuth clients, encryption keys, email bindings, or database IDs.

### Environment separation

- **Local development:** Wrangler local D1 under `.wrangler/state`; local variables may be loaded from ignored `.dev.vars`. Express has a separate `.env`. Never inspect or copy secret values when setting up tests.
- **Disposable testing:** New D1 database, Worker, Pages project, OAuth clients, provider accounts, test-only encryption key, and synthetic files. Use the `wrangler.stage67.*.example.jsonc` templates after replacing all `stage67` suffixes with a unique test identifier and filling in only the newly created test D1 ID.
- **Production:** No production environment was inspected or modified. Do not reuse its D1, secrets, OAuth clients, or provider accounts.

The Free-plan account can host isolated Worker/Pages/D1 resources within its account allowances, but actual quota availability has not been inspected. If the account has no remaining Free-plan capacity, stop; do not upgrade, start a trial, or share production resources.

## 2. Isolated testing setup (manual, after approval only)

No commands in this section were run. Creating resources and deploying the test app require your explicit approval.

1. In Cloudflare, identify the account and confirm available Free-plan quotas. Create a **new disposable D1** and record its ID privately. Do not select or reuse any existing database.
2. Make private working copies of:
   - `wrangler.stage67.worker.example.jsonc`
   - `wrangler.stage67.pages.example.jsonc`
   Replace every template suffix consistently with a random test-only identifier. Set the Worker template's D1 ID to the newly created disposable D1 ID. Do not edit the existing production/local config files for test setup.
3. Keep the two config copies outside Git or add only the exact filenames to your private local ignore file. Do not commit resource IDs or secret values.
4. Configure dedicated OAuth applications and Worker secrets as described below. Enter secret values only through Cloudflare's secret prompt. Never use command-line arguments, browser frontend variables, or shell history for secret values.
5. Before any remote deploy or migration, inspect both private configs and confirm the exact Worker name, Pages project name, and newly created D1 name/ID. Do not run `wrangler deploy` or `wrangler d1 migrations apply --remote` with `wrangler.worker.jsonc`.
6. Only after explicit approval of the prepared environment, deploy the test Worker and Pages project using their separate configs. Apply migrations **only** to the named disposable D1 using the test Worker config.
7. Set `APP_BASE_URL` to that test Pages `pages.dev` origin. Register the corresponding exact callback URL at each provider. Never use customer accounts or customer media.
8. Disable/delete the test resources after the approved test window; first disconnect only test provider accounts and confirm cleanup targets by exact test names. Do not use wildcard deletion commands.

The Pages Service Binding must point to the disposable test Worker name, and that Worker must bind only to the disposable test D1. The test Worker cron, if enabled, can then affect only test upload metadata.

## 3. Provider test preparation

For all providers, use a dedicated test identity/account and harmless synthetic files (for example, a small JPEG and a larger generated binary/image). Confirm that the connected account is the test account before each test. Keep test files in the provider's app-specific test folder where supported.

The callback origin must be the test Pages project:

- Google Drive: `https://<test-pages-project>.pages.dev/api/oauth/google/callback`
- Microsoft OneDrive: `https://<test-pages-project>.pages.dev/api/oauth/onedrive/callback`
- Dropbox: `https://<test-pages-project>.pages.dev/api/oauth/dropbox/callback`

Configure each callback exactly in its provider console and set the matching `*_REDIRECT_URI` Worker variable. No callback domain or OAuth client is provided by this repository.

### Google Drive

- **OAuth:** Dedicated Google OAuth client; set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URI`.
- **Requested scopes:** `drive.file`, `drive.metadata.readonly`, `userinfo.email` (the application requests their full Google scope URLs).
- **CORS:** Browser sends resumable `PUT` requests to `www.googleapis.com`; verify actual OPTIONS preflight, `Content-Range`, chunk acceptance, and exposed `Range` header in a real browser. Static CSP currently permits Google API connections. Provider CORS is not controlled by this app.
- **Procedure:** Connect test account; sync quota; upload a small synthetic image and larger harmless file; verify provider-side name/size and app metadata; reload/reselect the exact same file and test resume; cancel a separate upload; test preview/download and disconnect the test account. Verify provider-side state after cancellation; cancellation may leave a provider session until expiry.
- **Refresh:** Let a test token approach expiry or use a provider-supported revocation/re-consent flow. Confirm sync/upload refresh behavior without logging or copying tokens.

### Microsoft OneDrive

- **OAuth:** Dedicated Microsoft identity-platform application configured for the supported consumer-account flow; set `MICROSOFT_CLIENT_ID`, `MICROSOFT_CLIENT_SECRET`, `MICROSOFT_REDIRECT_URI`.
- **Requested permissions/scopes:** delegated `offline_access`, `User.Read`, `Files.ReadWrite`; consent only with the dedicated test account.
- **CORS:** Browser sends requests to the returned upload-session URL. Verify actual browser preflight and redirects. Upload fragments are configured as 10 MiB, a multiple of 320 KiB and below Microsoft's 60 MiB fragment maximum. The session URL requests must not include an OAuth bearer token.
- **Procedure:** Connect and sync the dedicated account; upload small and larger synthetic files; inspect browser network requests to confirm fragment lengths and absence of bearer authorization on the upload URL; verify provider-side file ID/name/size; test cancellation, interruption, reselect/resume, preview/download, and disconnect only the test account.

### Dropbox

- **OAuth:** Dedicated Dropbox app configured for **App Folder** access; set `DROPBOX_CLIENT_ID`, `DROPBOX_CLIENT_SECRET`, `DROPBOX_REDIRECT_URI`.
- **Requested scopes:** `account_info.read`, `files.content.write`, `files.metadata.read`; avoid broader access.
- **CORS:** Browser sends upload-session requests to `content.dropboxapi.com`; verify real-browser OPTIONS preflight for start, append and finish and provider responses.
- **Procedure:** Connect the dedicated test account; sync; upload synthetic small and larger files using the App Folder; verify provider-side content and metadata; test cancel/interruption/resume, preview/download, and disconnect. Confirm browser DevTools show no token in local/session storage, IndexedDB, URLs, referrers, console output, or application logs. The temporary upload token is expected only in request authorization headers held in the active page's memory.

## 4. Cloudflare CPU profiling harness

`cloudflare/profile-worker.js` is a separate profiling-only Worker entrypoint. `wrangler.profile.jsonc` defines a separate Worker name and has **no D1 binding, Pages binding, cron trigger, or production route**. It contains fixed synthetic fixtures and returns only operation name, a verified boolean, and elapsed milliseconds. The bearer secret is read from the Worker secret `PROFILE_TEST_TOKEN`; unauthenticated, unconfigured, and unknown routes return `404`. The handler does not log request data or fixture data.

Operations are separate POST paths:

- `/profile/pbkdf2` — verifies the existing PBKDF2-HMAC-SHA-256 600,000-iteration fixture.
- `/profile/scrypt` — verifies a fixed legacy Scrypt fixture using the application's existing parameters.
- `/profile/aes-gcm` — encrypts and decrypts a synthetic token object with a fixed **test-only** key.
- `/profile/recovery-code` — SHA-256 hashes and constant-time compares a synthetic recovery-code fixture. It does not access D1 or modify an account.

Test locally before any approved remote use:

```sh
node --test cloudflare/profile-worker.test.mjs
npx wrangler deploy --dry-run --config wrangler.profile.jsonc
```

The dry run does not deploy. The profile config name must be changed to a unique disposable name before any future remote deployment. Do not point the application Pages project at this Worker.

For a future **approved isolated remote profile only**:

1. Generate a random temporary bearer value using a password manager or secure random generator; do not put it in a command, source file, `.env`, or chat.
2. Change the profile Worker name to an unmistakable unique test name.
3. Deploy only `wrangler.profile.jsonc`; then set `PROFILE_TEST_TOKEN` using Wrangler's interactive secret prompt for that exact Worker.
4. Send requests only over the Worker `workers.dev` HTTPS URL. Keep the token in a local shell variable entered without echo, and use an HTTP client option that reads an authorization header from a protected temporary config/input. Never enable verbose HTTP logging or shell tracing. Do not use the test Pages app or a browser for this endpoint.
5. Invoke each operation separately and record the Workers dashboard invocation CPU-time metric and result. `elapsedMs` in the response is operation wall elapsed time, not proof of CPU time. If an operation is terminated by the Free CPU limit before a response, record it as a limit failure; do not raise limits or lower hash work factors.
6. Repeat each operation a small number of times to observe cold/warm variation. Do not submit attacker-controlled passwords or user data.
7. Delete the temporary secret and profile Worker after profiling; confirm the exact unique test Worker name before deletion.

Cloudflare credentials are not available in this workspace, so remote CPU-time profiling cannot currently be performed. The fixture harness is preparation, not a live result. The Free plan's per-invocation CPU limit and whether these operations fit must be confirmed by actual remote invocation metrics.

## 5. Browser acceptance checklist

Record browser version, OS/device, Pages test URL, provider test account label (not email/token), date, file type/size, and pass/fail plus evidence location. Never put tokens, cookies, secret-bearing screenshots, or customer data in evidence.

### Desktop Chrome and Edge

- [ ] Registration or dedicated-account sign-in; sign-out; refresh and session validation.
- [ ] Google sign-in only if a dedicated Google sign-in client and test identity are configured.
- [ ] Generate recovery codes, store them securely, use one on a disposable account, and confirm the code cannot be reused.
- [ ] Connect, sync, set default, and disconnect each test storage account independently.
- [ ] Upload small image and larger harmless file; verify progress and provider-side completion/name/size.
- [ ] Cancel during transfer and verify no app-side completion is recorded.
- [ ] Interrupt network, refresh page, reselect the exact file, and verify checksum/session resume or an explicit safe retry.
- [ ] Preview and download; verify source URL/redirect behavior and no Worker media-byte request.
- [ ] Inspect CORS/preflight, request headers, fragment sizes, browser storage, console, and logs for credential leakage.
- [ ] Check responsive layouts at supported viewport sizes.

### Mobile Safari (actual iPhone/iPad only)

- [ ] Record physical device model, iOS version, Safari version, and network type.
- [ ] Authentication, recovery, each provider connect/sync/disconnect.
- [ ] Small and larger synthetic upload, progress, cancellation, backgrounding, screen lock, tab switch, and interrupted-network behavior.
- [ ] Return to tab, refresh, reselect exact file, and verify safe resume or explicit retry.
- [ ] Preview/download and responsive layout.
- [ ] Do not infer iPhone Safari behavior from desktop emulation or another browser.

Compatibility is not established until real test results are recorded.

## 6. Encrypted D1 backup preparation

No remote export was run. Use only the disposable test D1 and test Worker config after the environment is approved. Never put D1 exports, encryption keys, or credentials in the repository.

1. Create a restricted backup directory on a controlled device and ensure adequate free space.
2. Export only the named disposable database with its test config, using `wrangler d1 export ... --remote --output <private-path>`. Confirm the database name and config before pressing enter. The SQL contains personal test metadata and encrypted provider credentials.
3. Encrypt the export immediately with an offline/organization-controlled encryption recipient (for example, `age -r <test-backup-recipient> -o <backup.sql.age> <backup.sql>`). Do not put the private decryption key or `TOKEN_ENCRYPTION_KEY` beside the backup. Remove plaintext only after encryption success is verified, following the host's secure-storage procedure.
4. Preserve the test `TOKEN_ENCRYPTION_KEY` separately and unchanged. It is distinct from the backup encryption key; without it, encrypted provider credentials in restored test D1 cannot be decrypted.
5. Verify the encrypted file can be decrypted by the authorized operator, then restore a copy into a **new disposable local D1** with the correct test schema. Run integrity checks/foreign-key validation and verify a synthetic test account plus encrypted token ciphertext can be read and decrypted using the test key. Do not restore into the remote source database.
6. Keep encrypted backups for a documented short testing window, such as 30 days, then delete the exact backup files and securely remove key copies according to the test account's retention policy.

Production backup frequency/retention is not configured or verified by this preparation. No automated backup is introduced.

## 7. Safety review and current blockers

- Separate example configs use explicit `stage67-test` names and a placeholder D1 ID; no remote config or resource was created.
- The profiling Worker is separate from application routing and does not bind D1, Pages, or cron.
- Test procedure routes browser file bytes directly to providers; application Worker routes exchange metadata and upload-session capabilities only.
- App account disconnect/delete can be destructive. Use only the dedicated test account and verify the selected test account before any disconnect or provider deletion. Do not test provider deletion against real files.
- The existing Express fallback is unchanged.
- At the end of Stage 6.7 preparation, no remote migration, deployment, provider connection, export, backup, or production operation had been performed. Stage 6.8 activity is recorded below.

Remaining blockers for broader provider/browser acceptance: dedicated OAuth applications and test accounts, real desktop/mobile browser testing, and an approved test window. The Stage 6.8 D1 and profiling Worker exist separately; their final cleanup still requires approval.

## 8. Manual actions for broader acceptance

1. If broader provider tests are approved, configure dedicated OAuth applications and test accounts; register exact callback URLs.
2. Run provider and browser acceptance checks with synthetic files and test identities only.
3. Approve deletion of the exact Stage 6.8 test D1 and profiling Worker when no longer needed.

## Stage 6.8 resource-creation attempt

On 2026-12-14, Wrangler authenticated to account `c8ef5c87b239a17dedfd6c0ddaaabd06`, matching the account from the earlier read-only inventory. The inventory contained D1 `pipwise` (`2d0a4051-1aa5-4025-b0b7-aff55dbd443c`) and no Pages projects. The configured application Worker name was absent. The account plan was confirmed as Free.

Cloudflare's [Workers pricing and limits](https://developers.cloudflare.com/workers/platform/pricing/) specify 100,000 requests/day and 10 ms CPU per invocation on Free. [D1 pricing and limits](https://developers.cloudflare.com/d1/platform/pricing/) specify 10 databases, 5 GB total storage, 5 million rows read/day, and 100,000 rows written/day. The account had one D1 before testing; the new database brought it to two, with 270 kB stored and 499 rows read/160 written during checks. Four profiling requests were made. Persistent Worker observability was disabled; CPU and wall time were read from a temporary `wrangler tail` session, which does not store logs.

**Status: controlled test completed; production untouched.** Created only D1 `tlotlang-stage68-test-db-20261214-1014` (`9280fb7d-aa21-4ac5-bf00-94a7a83961ec`). The ignored config `.wrangler/stage68-d1.jsonc` references only this database; `pipwise` and `wrangler.worker.jsonc` were not used for test operations. All five migrations were applied. The remote schema contains 15 application tables; indexes and ownership triggers are present, `PRAGMA foreign_key_check` returned no violations, and synthetic cross-tenant insert/read/cascade checks passed.

Created and deployed profiling Worker `tlotlang-stage68-profile-20261214-1014` at <https://tlotlang-stage68-profile-20261214-1014.sebakokgosi.workers.dev>. Its active version is `344e14fc-92a2-4a71-8b6e-9ac36a6feae1`. The isolated profile config has no D1, Pages, service, or cron bindings. Only the temporary `PROFILE_TEST_TOKEN` secret was set; it was deleted after testing, the local token file was removed, and an unauthenticated request returned 404.

Cloudflare live-tail CPU/wall measurements (milliseconds):

| Operation | CPU | Wall | Result |
|---|---:|---:|---|
| PBKDF2-SHA-256 (600,000 iterations) | 2 | 3 | HTTP 500; verification did not complete, and the harness did not expose the cause |
| Legacy Scrypt | 72 | 73 | Verified |
| AES-GCM | 2 | 3 | Verified |
| Recovery-code hash and comparison | 1 | 3 | Verified |

The Scrypt invocation exceeded the published 10 ms Free CPU limit but succeeded in this run; do not treat that as a guaranteed allowance or reduce the password work factor. PBKDF2's generic failure response did not identify why verification failed. No hashing or other security setting was changed. No Pages project, provider OAuth app, paid service, application deployment, or production-data import was created or performed.

## Stage 6.8.1 — authentication CPU diagnosis

Only the existing disposable profiling Worker and test D1 were inspected or used. The Worker was temporarily instrumented to log an allowlisted exception name/message and one stack frame; it did not log input, hashes, tokens, secrets, or full exception stacks. That diagnostic change was then reverted and the original profile harness redeployed. The temporary profiling secret and local token file were removed; `secret list` is empty and unauthenticated access returns 404. The test D1 remains unchanged.

The PBKDF2 error was reproduced three times. Each request returned HTTP 500 with `outcome=ok` and no CPU-limit outcome:

| Attempt | CPU | Wall | Cloudflare result |
|---|---:|---:|---|
| 1 | 3 ms | 4 ms | HTTP 500, `outcome=ok` |
| 2 | 2 ms | 3 ms | HTTP 500, `outcome=ok` |
| 3 | 2 ms | 3 ms | HTTP 500, `outcome=ok` |

Sanitized exception: `NotSupportedError: Pbkdf2 failed: iteration counts above 100000 are not supported (requested 600000).` Cloudflare's stack frame was `verifyPassword (file:///bundle/profile-worker.js:1021:39)`, mapped to [`auth-crypto.js`](../cloudflare/auth-crypto.js) line 86, the `crypto.subtle.deriveBits` call. This is a Workers Web Crypto iteration-count restriction, not a harness fixture mismatch or CPU exhaustion; the operation was rejected before meaningful derivation. Node-based profile tests pass, but do not override the Workers runtime result.

Legacy Scrypt was run three more times; every response was HTTP 200 with `outcome=ok`, and none reported `exceededCpu`:

| Attempt | CPU | Wall |
|---|---:|---:|
| Stage 6.8 baseline | 72 ms | 73 ms |
| Repeat 1 | 91 ms | 92 ms |
| Repeat 2 | 134 ms | 138 ms |
| Repeat 3 | 134 ms | 135 ms |

All four Scrypt CPU values exceed the published Free 10 ms invocation limit. Cloudflare permitted these runs, but this is not reliable or guaranteed Free-plan compatibility.

In the Cloudflare Worker auth flow, `POST /api/auth/register` calls `hashPassword` (PBKDF2, 600,000 iterations). `POST /api/auth/login` calls `verifyPassword`: `pbkdf2-sha256$` hashes use PBKDF2, while legacy `scrypt$` hashes use Scrypt. A successful legacy login sets `needsUpgrade` and immediately calls `hashPassword`, so it also reaches the rejected 600,000-iteration PBKDF2 operation. Password reset and recovery also call `hashPassword`. See [`auth.js`](../cloudflare/auth.js) and [`auth-crypto.js`](../cloudflare/auth-crypto.js).

**Free-plan reliability finding:** New-password registration and PBKDF2 login cannot complete under the current Worker Web Crypto limit. Legacy Scrypt verification succeeded in these tests but exceeded the CPU limit on every run; moreover, the subsequent PBKDF2 upgrade fails. Therefore neither new-password registration nor legacy-password login is reliable on the current Free configuration. No work factor, algorithm, production credential, or production resource was changed. An approved security-preserving design/runtime decision is still required before authentication can be considered compatible.

The profile Worker was restored to the original harness (active version `b08df267-bbe8-4e72-9b0b-aec4dcb6c330`). No additional Cloudflare resources, paid services, application deployments, Pages projects, OAuth applications, or production-data imports were created.

## Stage 6.8.2 — PBKDF2 100,000-iteration compatibility

On 2026-12-14, the existing disposable profiling Worker was temporarily given a synthetic PBKDF2-HMAC-SHA-256 100,000-iteration operation. Each invocation generated a fresh 32-byte random password input and 16-byte salt. Only the operation name, trial number, and success marker were logged to correlate Cloudflare live-tail records; no password input, salt, derived value, bearer token, or secret was logged. The temporary route, log statement, and secret were removed after the trials. The Worker was restored to the original harness at version `35c60f72-fa08-42b2-8428-6c67569ea56f`; its secret list is empty and the removed route returns 404.

Five independent trials with complete live-tail records:

| Trial label | HTTP | Cloudflare CPU | Cloudflare wall | Client wall | Invocation outcome |
|---:|---:|---:|---:|---:|---|
| 60 | 200 | 18 ms | 18 ms | 132.716 ms | `ok` |
| 61 | 200 | 15 ms | 15 ms | 32.028 ms | `ok` |
| 62 | 200 | 19 ms | 19 ms | 50.620 ms | `ok` |
| 63 | 200 | 17 ms | 17 ms | 41.433 ms | `ok` |
| 64 | 200 | 17 ms | 17 ms | 35.885 ms | `ok` |

Cloudflare reports 10 ms CPU per HTTP request on Workers Free. All five invocations returned successfully, but every measured CPU value exceeded that limit. The successful `ok` outcome reflects Cloudflare's documented occasional isolate flexibility; it does not make this workload reliably compatible. The client wall values include network time. The harness's `performance.now()` response field rounded to 0 ms on these invocations, so it was not treated as either CPU or Worker wall time; the figures above are the top-level Cloudflare trace measurements.

### Password-storage guidance and available runtimes

The current [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) recommends Argon2id with at least 19 MiB, two iterations, and parallelism 1. Its PBKDF2-HMAC-SHA-256 recommendation is 600,000 iterations (noting PBKDF2 especially when FIPS-140 compliance is required). Therefore, 100,000 iterations is below OWASP's stated PBKDF2 recommendation and must not be presented as an OWASP-aligned password-storage setting.

Cloudflare's [Workers Web Crypto algorithm table](https://developers.cloudflare.com/workers/runtime-apis/web-crypto/) includes PBKDF2 and HKDF as derivation algorithms, but does not include Argon2id or Scrypt. HKDF and fast digest/HMAC operations are not password-hashing substitutes. Stage 6.8.1 established that this runtime rejects PBKDF2 iteration counts above 100,000. The separate legacy Scrypt implementation measured 91–134 ms CPU in its repeated trials, far above Free's 10 ms limit. Argon2id implemented with a third-party/WASM library would not be a native Web Crypto option; its memory and CPU behavior has not been measured here and must not be assumed to fit Free.

| Option | Security/runtime assessment |
|---|---|
| PBKDF2-HMAC-SHA-256 at 100,000 in this Worker | Supported by Web Crypto, but below OWASP's 600,000 recommendation and exceeded 10 ms CPU in all five trials. Reject as the production setting. |
| Existing Worker Scrypt | Repeated measurements exceed the Free CPU limit; success in some invocations is not a compatibility guarantee. Reject for password login on this Worker. |
| Argon2id in Worker via WASM/library | Could provide OWASP's preferred KDF, but is not native Web Crypto and has not been tested against Free CPU/memory constraints. Not a proven Free-plan solution. |
| Dedicated authentication authority or managed identity service | Viable architecture if it runs on a runtime/provider whose cost, data handling, availability, and KDF support are approved. Use Argon2id with OWASP parameters, or PBKDF2-HMAC-SHA-256 at 600,000 where appropriate. Cloudflare can remain the application/API edge and validate the authority's session/token. No provider or host is selected or activated by this investigation. |

### Legacy accounts and R0 recommendation

Do not lower the Scrypt work factor or replace existing hashes without authenticating the account holder. A dedicated Node authentication service can verify an existing Scrypt hash with its exact legacy parameters and, only after successful login, conditionally replace it with a newly salted, approved KDF hash using the submitted password. Keep the legacy verifier isolated to the transition period; require password reset for accounts that cannot be migrated safely or remain inactive past an approved cutoff. If using a managed identity service, first verify its secure hash-import/legacy-verification support; otherwise plan a password reset rather than exporting or weakening hashes. The current Express fallback has email/password and Google routes, but its `scryptSync` calls omit explicit cost options, so it is only a starting point and is not certified by these tests as meeting current OWASP guidance.

**Recommendation:** Do not implement email/password hashing or verification in the Workers Free request path. For R0, select a dedicated authentication authority (a reviewed managed identity service or a separately hosted Node service with explicit, OWASP-aligned Argon2id settings). Let that authority own registration, email verification, password reset/recovery, legacy Scrypt verification and gradual rehash, Google OIDC, account linking, and secure session issuance. Keep the Worker on application/API duties, validating the resulting session or token and preserving tenant authorization. Use Google OIDC as a separate sign-in method; it does not require password KDF work. Before implementation, approve the identity provider/hosting cost and data-handling model, account/session migration approach, and treatment of accounts whose legacy hashes cannot be verified or imported.

No production configuration, password algorithm, iteration count, credential, or resource was changed. The test D1 was not used or modified. No additional Cloudflare resources, paid services, Pages projects, OAuth applications, application deployments, or production-data imports were created or performed.

After profiling, read-only D1 checks reconfirmed the disposable database has 15 tables; `wrangler d1 info` and `sqlite_master` agreed. The broader `wrangler d1 list` response showed a stale `num_tables=0` summary for that database. The schema query reported `changed_db=false` and zero rows written. No command in this stage targeted `pipwise`.
