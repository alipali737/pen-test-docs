```table-of-contents
title: ## Table of Contents
style: nestedList # TOC style (nestedList|nestedOrderedList|inlineFirstLevel)
minLevel: 0 # Include headings from the specified level
maxLevel: 3 # Include headings up to the specified level
includeLinks: true # Make headings clickable
debugInConsole: false # Print debug info in Obsidian console
```

> [!info] How to use this note
> A reference of what to look for during a secure code review. Part 1 is language-agnostic. Part 2 is technology-specific and is meant to grow. Each finding lists **what it is**, **how to spot it**, and a **CWE** to cite in the report.
> Workflow: understand the app (entry points, trust boundaries, auth model) → run tooling for the easy wins → manually trace untrusted input to sinks → walk the checklists below.

---

# Part 1: General Findings

## Review Approach

### Trace data flow: sources to sinks
- **Sources** (untrusted input): HTTP params/headers/cookies/body, uploaded files and filenames, env vars, CLI args, DB content (second-order), message queues, files read from disk, 3rd-party API responses, deserialised objects.
- **Sinks** (dangerous operations): SQL/NoSQL queries, OS commands, file paths, HTML output, deserialisers, XML parsers, template engines, `eval`, redirects, outbound HTTP, log writers, memory copies.
- Look for sanitisation/validation *between* the two, then check it is correct, applied on every path, and applied in the right order (validate → canonicalise → *then* check, not the reverse).

### Review hotspots (start here)
- Authentication, session, password reset, MFA and registration flows
- Authorisation middleware / decorators / policy code, and routes that bypass them
- File upload/download, import/export, archive extraction
- Anything parsing a complex format (XML, YAML, JSON, PDF, images, serialised blobs)
- Custom crypto, custom auth, custom "sanitisers", custom parsers
- Admin / debug / internal / legacy / "v1" endpoints
- Build, CI and deployment config, Dockerfiles, IaC
- Code comments containing `TODO`, `FIXME`, `HACK`, `temporary`, `workaround`, `bypass`, `skip`

---

## Injection

### SQL injection (CWE-89)
- String concatenation / interpolation / `format` / `+` / f-strings building queries.
- Parameterisation used for values but not for **identifiers** (`ORDER BY`, column/table names, `LIMIT`) which can't be bound, so they need allowlisting.
- ORM raw-query escape hatches (`raw()`, `execute()`, `createNativeQuery`, `FromSqlRaw`, `$queryRawUnsafe`).
- `LIKE` clauses not escaping `%` / `_` (wildcard abuse / DoS).
- Stored procedures that build dynamic SQL internally.
- **Second-order**: data stored safely, then later concatenated into a query.

### NoSQL injection (CWE-943)
- User-controlled JSON object passed straight to the query (`{"$ne": null}`, `$where`, `$regex`).
- Body parsers that allow objects where strings were expected (`password[$ne]=x`).

### OS command injection (CWE-78)
- Shell invocation with string concatenation (`system`, `exec`, `popen`, `Runtime.exec`, `os.system`, `subprocess(..., shell=True)`, backticks, `child_process.exec`).
- **Argument injection** even without a shell: user value starting with `-` interpreted as a flag (`--output=`, `-oProxyCommand`). Look for missing `--` separators.
- Wildcard injection (`tar *`, `rsync *`).
- Reliance on blocklists of characters (`;`, `|`, `&`) rather than avoiding the shell.

### Code injection / eval (CWE-94, CWE-95)
- `eval`, `exec`, `Function()`, `setTimeout(string)`, `compile`, reflection with user-controlled class/method names, dynamic `require`/`import`, expression languages (SpEL, OGNL, MVEL).

### Template injection (CWE-1336)
- User input concatenated into the **template string** (as opposed to passed as context data). Server-side leads to RCE; client-side (Angular etc.) leads to XSS.

### LDAP / XPath / header / CRLF injection (CWE-90, CWE-643, CWE-113)
- Filters built by concatenation. User input in HTTP response headers, `Location`, `Set-Cookie`, or emails (`\r\n` allows header/SMTP injection).

### Log injection / forging (CWE-117)
- Raw user input written to logs without neutralising newlines; allows fake log entries and, in some viewers, XSS.

### XSS (CWE-79)
- Output not encoded for its **context** (HTML body, attribute, JS, URL, CSS each differ).
- Raw-output escape hatches: `innerHTML`, `document.write`, `dangerouslySetInnerHTML`, `v-html`, `[innerHTML]`, `bypassSecurityTrust*`, `|safe`, `{!! !!}`, `<%- %>`, `@Html.Raw`, `th:utext`.
- DOM XSS: `location.hash/search`, `postMessage` handlers without origin checks, `javascript:` URLs in `href`/`src`.
- Custom HTML sanitisers / regex-based tag stripping.
- Stored values re-rendered in a different context (e.g. admin panels, PDFs, emails).

### XXE (CWE-611)
- XML parsers with DTDs / external entities enabled (default in many older libraries). Also affects SVG, DOCX/XLSX, SOAP, SAML.

### Expression/format-string issues (CWE-134)
- User-controlled format strings (`printf(user)`, `String.format(user, ...)`, Python `str.format()` with user format string allowing attribute traversal).

---

## Authentication

### Weak or missing authentication (CWE-287, CWE-306)
- Endpoints missing auth middleware (check **every** route, especially ones added later, WebSocket handlers, GraphQL resolvers, internal/admin/health/debug endpoints).
- Auth enforced on the front-end only.
- Authentication decided by client-controlled data (headers like `X-Forwarded-For`, `X-Original-URL`, `X-Is-Admin`; hidden fields; cookies).
- Fail-open logic: `try { authCheck() } catch { /* continue */ }`.

### Credential handling (CWE-256, CWE-257, CWE-916)
- Passwords stored in plaintext, reversibly encrypted, or hashed with fast/unsalted hashes (MD5, SHA1, SHA256 alone). Expect bcrypt / scrypt / Argon2 / PBKDF2 with sufficient work factor.
- Hash comparison using `==` rather than constant-time compare (timing attack).
- Passwords logged, returned in API responses, or stored in cookies / local storage.
- Default or hardcoded credentials, seeded admin accounts.
- No password policy, or policy only enforced client-side.

### Login mechanism flaws (CWE-307, CWE-204)
- No lockout / rate limiting / throttling on login, MFA, password reset, or OTP.
- User enumeration through different messages, status codes, or response timing (login, reset, registration).
- Auth bypass through type juggling or loose comparison (`==` vs `===`, PHP `0 == "abc"`, magic hashes `0e...`).
- Null/empty password or username handling (LDAP anonymous bind with empty password succeeds).

### Password reset / account recovery (CWE-640)
- Predictable tokens (timestamp, sequential ID, weak PRNG, hash of email).
- Tokens not expiring, not single-use, or not invalidated when the password changes.
- Reset links built from the `Host` header (host header poisoning).
- Token or reset link leaked in response body, logs, or `Referer`.
- Security questions with guessable answers.

### MFA (CWE-308)
- MFA step skippable by directly calling a later endpoint or changing a client-side flag.
- OTP not bound to the session/user, reusable, long-lived, or brute-forceable (no attempt limit).
- Recovery / "remember me" paths that bypass MFA.

### Session management (CWE-384, CWE-613, CWE-614, CWE-1004)
- Session ID not regenerated at login / privilege change (session fixation).
- Session not invalidated server-side at logout or password change; tokens that live forever.
- Cookie missing `Secure`, `HttpOnly`, or `SameSite`. Session ID in URL.
- Weak/predictable session identifiers.
- No concurrent session controls where required.

### JWT and token handling (CWE-347)
- `alg: none` accepted; algorithm taken from the token header (RS256→HS256 confusion using the public key as the HMAC secret).
- Signature not verified (`decode` used instead of `verify`).
- Weak or hardcoded signing secret; secret committed to repo.
- Missing validation of `exp`, `nbf`, `iss`, `aud`.
- `kid` / `jku` / `x5u` header injection (path traversal, SQLi, SSRF).
- Sensitive data in the payload (JWTs are encoded, not encrypted).
- No revocation mechanism.

### OAuth / OIDC / SAML (CWE-601, CWE-290)
- `redirect_uri` validated with prefix/substring/regex instead of exact match.
- Missing or unchecked `state` (CSRF) / `nonce`; PKCE not used for public clients.
- Implicit flow, tokens in URL fragments/logs.
- Account linking by unverified email (pre-account takeover).
- SAML: signature validated on wrong element, XML signature wrapping, comments in NameID, XXE in parser.
- Trusting ID token claims without verifying signature, `aud`, `iss`.

---

## Authorisation and Access Control

### Broken object-level authorisation / IDOR (CWE-639, CWE-284)
- Object fetched by user-supplied ID with no ownership/tenant check (`/orders/123`). Check **read, update, delete, and list** separately.
- Authorisation checked on the parent but not the child, or on GET but not PUT/DELETE/PATCH (verb tampering).
- Bulk/batch/export endpoints and GraphQL nested queries that skip the per-object check.
- Multi-tenancy: tenant ID taken from the request body instead of the session; missing tenant filter in queries; cache keys that don't include the tenant.

### Broken function-level authorisation / privilege escalation (CWE-269, CWE-285)
- Admin functions guarded only by hiding the UI.
- Role/permission checks inconsistent across routes (decorator missing on one handler).
- Roles/claims accepted from client (JWT claims unverified, request parameter `role=admin`).
- Self-service endpoints that let a user change their own role/group/permissions.
- Privilege checks done on a stale cached copy, or TOCTOU between check and use (CWE-367).

### Mass assignment / over-posting (CWE-915)
- Request body bound directly to an entity/model (`Object.assign(user, req.body)`, `@RequestBody User`, Rails `params.permit!`, Django `fields = '__all__'`, Mongoose `new Model(req.body)`). Look for `isAdmin`, `role`, `balance`, `verified`, `owner_id`.

### Path-based access control bypass
- Rules matched on raw path vs the normalised path (`//admin`, `/admin/`, `/ADMIN`, `/admin;x=y`, `/%2e/admin`, `..;/`).
- Proxy/framework path-parsing differences; authorisation configured per URL pattern rather than per handler.

### Business logic (CWE-840, CWE-841)
- Workflow steps that can be skipped, repeated, or reordered (skip payment, skip verification).
- Race conditions on balance / coupon / limit / inventory (check-then-act without locking or a transaction) (CWE-362).
- Negative numbers, zero, huge values, fractional amounts, integer overflow in quantities and prices.
- Price/discount/total computed client-side or accepted from the request.
- Limits and quotas only enforced in the UI.
- State changes via GET.

---

## Input Handling and Validation

### Path traversal (CWE-22)
- User input in file paths (`../`, absolute paths, URL-encoded / double-encoded, `..\`, null bytes in old runtimes, Windows alternate data streams / reserved names).
- Validation done **before** canonicalisation/decoding; prefix check on the string rather than on the resolved path (`/data/uploads` also matches `/data/uploads-secret`).
- Zip-slip: archive entries with `../` names extracted without checking the destination (CWE-22). Also symlinks inside archives.
- Download/"view file"/template/language/theme parameters that map to filenames.
- `Content-Disposition` filename taken unchecked from the user.

### File upload (CWE-434)
- Trust in client `Content-Type` or extension; no magic-byte validation; blocklist of extensions instead of allowlist.
- Double extensions, case tricks, trailing dots/spaces, `.htaccess` / `web.config` upload.
- Files stored inside the web root or served with an executable/HTML MIME type (stored XSS via SVG/HTML).
- User-controlled filename/path; overwriting existing files.
- No size limit, decompression bombs, image-processing libs (ImageTragick), polyglots.
- Uploaded content later processed server-side (thumbnailing, virus scan, document conversion).

### SSRF (CWE-918)
- Server fetching a user-supplied URL (webhooks, link previews, import-from-URL, PDF/HTML renderers, avatar fetch, XML/SVG external refs).
- Validation by hostname string only: bypasses via DNS rebinding, redirects, `@`/`#` parsing tricks, decimal/octal/hex IPs, IPv6, `localhost` aliases, cloud metadata (`169.254.169.254`).
- Allowlist check done on the URL, but a separate HTTP client follows redirects.
- Non-HTTP schemes (`file://`, `gopher://`, `ftp://`).

### Open redirect (CWE-601)
- Redirect target taken from `next`, `returnUrl`, `redirect`, `url` params without allowlist. Check `//evil.com`, `/\evil.com`, `https:evil.com`, `@` tricks, and "startsWith" checks.

### Unsafe deserialisation (CWE-502)
- Native object deserialisation of untrusted data (Java `ObjectInputStream`, .NET `BinaryFormatter`/`Json.NET TypeNameHandling`, Python `pickle`/`yaml.load`, PHP `unserialize`, Ruby `Marshal`/`YAML.load`, Node `node-serialize`).
- Polymorphic JSON/XML deserialisation with attacker-controlled type information.
- Serialised data in cookies, hidden fields, caches, queues, or signed with a weak/known key.
- Gadget libraries on the classpath (Commons Collections, etc.).

### Validation weaknesses (CWE-20, CWE-1284)
- Client-side-only validation.
- Blocklists / "sanitising" by stripping bad strings (bypassed by nesting, e.g. `....//`, `<scr<script>ipt>`) rather than allowlisting or encoding.
- Validation of one representation, use of another (Unicode normalisation, case folding, encoding differences, parser differentials between components).
- Regex issues: unanchored (`^`/`$` missing, multiline mode letting `\n` through), `.` not matching newline, greedy matches.
- Length/size validation missing or applied after processing; length measured in characters vs bytes vs UTF-16 code units.
- Type confusion: expecting a string but receiving an array/object, or numeric strings vs numbers.
- Inconsistent handling of duplicate parameters / HTTP parameter pollution (CWE-235).
- Validation applied on one entry point but not others reaching the same sink.

### Regular expression DoS (CWE-1333)
- Nested quantifiers / overlapping alternation (`(a+)+`, `(.*)*`, `(a|a)*`) applied to user-controlled input.

### CSRF (CWE-352)
- State-changing endpoints with cookie auth and no anti-CSRF token / `SameSite` / custom-header requirement.
- Token not tied to session, not validated when absent, or validated only on POST.
- CORS misconfigured with credentials (see Configuration).
- JSON endpoints that accept `text/plain` / form content types.

---

## Cryptography

### Weak algorithms and modes (CWE-327, CWE-328)
- MD5, SHA-1, DES/3DES, RC4, ECB mode, RSA PKCS#1 v1.5 for encryption, RSA < 2048, plain (non-HMAC) hash used for integrity or "signatures".
- Unauthenticated encryption (CBC without MAC, enabling padding oracle, CWE-649). Prefer AES-GCM / ChaCha20-Poly1305.

### Keys, IVs and randomness (CWE-330, CWE-329, CWE-321, CWE-338)
- Non-cryptographic PRNG for security values (`Math.random`, `rand()`, `java.util.Random`, Python `random`, `System.Random`, `mt_rand`), including tokens, passwords, IDs, nonces, salts.
- Predictable seeds (time, PID, constant).
- Static / reused / zero IV or nonce (catastrophic for GCM and CTR).
- Hardcoded keys, keys derived directly from passwords without a KDF, keys stored beside the data they protect, keys in the repo or client bundle.
- Missing key rotation.

### Misuse of primitives (CWE-325, CWE-326)
- Home-rolled crypto/protocols, "encoding" (Base64, XOR, ROT) used as encryption.
- Signatures/MACs compared non-constant-time; MAC computed over ambiguous concatenation (`H(a || b)`), length-extension with raw hash secrets.
- Missing integrity check on stored/transmitted encrypted data.
- Truncated hashes or tags.

### Transport security (CWE-295, CWE-319)
- TLS certificate / hostname validation disabled (`verify=False`, `InsecureSkipVerify`, `rejectUnauthorized: false`, custom `TrustManager` / `HostnameVerifier` that returns true, `ServerCertificateValidationCallback = ... true`).
- Plain HTTP/FTP/Telnet/LDAP for sensitive data, old protocol versions (SSLv3, TLS 1.0/1.1), weak cipher suites.
- Missing HSTS; mixed content; certificate pinning disabled or bypassable.

---

## Secrets and Sensitive Data

### Hardcoded secrets (CWE-798, CWE-259)
- API keys, tokens, passwords, private keys, connection strings in source, config, tests, Dockerfiles, CI files, mobile/JS bundles.
- **Check git history**, not just HEAD (removed secrets stay in history). Check `.env` committed, `*.pem`, `id_rsa`, `*.pfx`, `appsettings.*.json`, `terraform.tfstate`.
- Default / placeholder secrets that are used if the env var is unset (`os.getenv("SECRET", "changeme")`).

### Sensitive data exposure (CWE-200, CWE-312, CWE-532)
- PII/secrets/tokens in logs, error messages, URLs / query strings, analytics, crash reports, cache, backups.
- Stored in plaintext in DB, cookies, `localStorage`, or on mobile storage; sensitive data not cleared from memory (CWE-244).
- API responses returning whole objects (password hashes, internal IDs, tokens, other users' data), relying on the UI to filter (excessive data exposure).
- Verbose errors, stack traces, debug mode, SQL errors returned to users (CWE-209).
- Missing `Cache-Control: no-store` on sensitive responses.
- Sensitive data in `Referer` leakage or third-party scripts.

### Data retention and lifecycle
- Soft-deleted data still accessible, temp files not cleaned up, secrets left in core dumps/swap.

---

## Error Handling, Logging and Resilience

### Error handling (CWE-209, CWE-248, CWE-755)
- **Fail-open** exception handling (catching and continuing, empty `catch`, returning "success" or default/true).
- Catching generic exceptions that mask security failures; swallowed errors leaving partial state.
- Exceptions leaking internal paths, queries, versions, or stack traces.
- Resources not released on error paths (leaks → DoS).

### Logging and monitoring (CWE-778)
- Security events not logged (login failures, access-control failures, input validation failures, privilege changes).
- Sensitive data logged. Logs not protected/tamper-evident. Log injection.

### Denial of service / resource exhaustion (CWE-400, CWE-770)
- No limits on request size, page size / `limit` param, nesting depth (JSON/XML/GraphQL), number of items in bulk operations, file upload size, regex complexity.
- Unbounded loops/recursion on user input; expensive operations (hashing, image resize, report generation) callable without rate limiting.
- XML entity expansion (billion laughs), zip bombs.
- Unbounded memory growth (caches, queues, session stores, maps keyed by user input).
- Locks/threads/connections held while waiting on external calls with no timeouts.

### Concurrency (CWE-362, CWE-367, CWE-366)
- TOCTOU on files and permission checks. Shared mutable state in singletons/handlers/static fields (user data leaking between requests).
- Non-atomic read-modify-write on balances, counters, tokens; missing DB transactions or unique constraints.
- Thread-unsafe use of non-thread-safe classes (e.g. `SimpleDateFormat`, shared `DbContext`).

---

## Memory Safety (C, C++, unsafe Rust, native extensions)

> Look for these in native code, JNI/P-Invoke/FFI layers, and "unsafe" blocks.

- **Buffer overflow** (CWE-120, CWE-787, CWE-125): `strcpy`, `strcat`, `sprintf`, `gets`, `scanf("%s")`, `memcpy` / `read` with a length from an untrusted source or unchecked against the destination size; off-by-one (`<=` vs `<`, missing NUL terminator space); `strncpy` not terminating.
- **Integer overflow / truncation / signedness** (CWE-190, CWE-191, CWE-681, CWE-195): `size = count * elem_size` wrapping before `malloc`; signed length compared then used as `size_t`; `long` → `int` casts; `unsigned` subtraction underflow; `int` used for sizes/offsets.
- **Use-after-free / double free** (CWE-416, CWE-415): pointer used after `free`/`delete`, ownership unclear, error paths that free twice, iterator invalidation.
- **Uninitialised memory** (CWE-908, CWE-457): struct padding / uninitialised buffers copied to the user (info leak).
- **Format string** (CWE-134): `printf(userInput)`.
- **Null pointer dereference** (CWE-476); **stack exhaustion** via recursion / `alloca` / VLAs with user size.
- Mixing `new[]`/`delete`, `malloc`/`delete`; missing bounds checks on array index from input; `memset` for secrets being optimised away (use `explicit_bzero` / `SecureZeroMemory`).
- Unsafe functions without bounds: see CERT C / CWE banned-function lists.

---

## Configuration and Infrastructure as Code

### Application configuration (CWE-16)
- Debug mode / verbose errors / dev tools / profilers / Swagger / actuator / `phpinfo` enabled in production.
- Default credentials, sample apps, directory listings, open admin consoles.
- Missing security headers (`Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`/`frame-ancestors`, `Referrer-Policy`, `Permissions-Policy`, HSTS).
- Overly permissive **CORS**: reflecting the `Origin` header, `null` origin allowed, wildcard with credentials, regex/`endsWith` origin checks (`evil-example.com`).
- Insecure cookie/session defaults; unsafe `X-Forwarded-*` trust (trusting proxy headers from anywhere).
- Different security config per environment where "prod" is weaker than expected (or tests disabling security that leaks to prod).

### Containers and IaC (CWE-250, CWE-732)
- Dockerfiles: running as root, `latest` / unpinned base images, secrets in `ENV`/`ARG`/layers, `ADD` from URLs, `--privileged`, mounted Docker socket, broad `COPY . .` that includes secrets/`.git`.
- Kubernetes: privileged pods, `hostPath`/`hostNetwork`, no resource limits, default service account with broad RBAC, secrets in plain manifests.
- Terraform / CloudFormation: public buckets, `0.0.0.0/0` ingress, `*:*` IAM policies, unencrypted storage, secrets in state files.
- CI/CD pipelines: secrets exposed to forked-PR builds, `pull_request_target` checkouts of untrusted code, script injection via `${{ github.event.* }}` interpolation, unpinned third-party actions, over-permissive tokens.
- File permissions (`chmod 777`, world-readable keys/config, temp files with predictable names in shared dirs, CWE-377).

---

## Dependencies and Supply Chain

- Known-vulnerable or end-of-life components (CWE-1104, CWE-1395). Run SCA tooling (OWASP Dependency-Check, `npm audit`, `pip-audit`, `osv-scanner`, Snyk, Trivy) and check the actual **reachability** of the vulnerable code.
- Unpinned versions / no lockfile / floating ranges / `latest`.
- Dependency confusion: internal package names that also resolve from a public registry; misconfigured registries.
- Typosquatting / abandoned / low-reputation packages.
- Install scripts / `postinstall` hooks; downloading and executing code at build or run time (`curl | sh`); unverified downloads without checksum/signature (CWE-494).
- Vendored/copied library code (old, never updated).
- Auto-update mechanisms without signature verification.

---

## Code Quality Issues that Hide Security Bugs

### Complexity and maintainability
- Overly complex code / deeply nested conditionals / large functions (`High Conditional Complexity Leading to Reduced Code Comprehension`). Findings hide here and developers can't reason about it.
- Copy-pasted logic where only some copies were fixed.
- Security logic duplicated across layers (inconsistent) rather than centralised.

### Hardcoded values / magic numbers (CWE-547)
- Magic numbers for sizes, limits, timeouts, offsets, roles (`if (role == 3)`), status codes. Hardcoded URLs, IPs, hostnames, file paths, feature flags that should be config.

### Silent logic errors
- **Numeric**: `long` cast to 32-bit `int`; float precision for money (use decimal types); integer division; rounding; overflow/wraparound; signed/unsigned mismatch.
- **Localisation / text**: case conversion (`toLowerCase()` / `toUpperCase()` without a locale: the Turkish dotted/dotless `i` issue), string comparison and sorting varying by culture, Unicode normalisation, encodings (UTF-8 vs platform default), date/time zones, DST, leap years/days.
- **Assignment vs comparison** typos (`=` in `if`), operator precedence mistakes, inverted conditions, `&&` vs `||` errors, missing `break` (switch fall-through), off-by-one in loops/ranges, short-circuit evaluation hiding side effects.
- Reliance on dictionary/set iteration order, or on default values (null / 0 / empty string treated as "valid" or "authorised").
- **Wrong-operand bugs**: comparing a variable to itself, checking the wrong variable after a refactor, redundant checks that are always true/false.

### Ambiguity introduced by data types
- Two-digit year format (`yy` vs `yyyy`); `YYYY` (week-year) vs `yyyy` in date formats; `MM` vs `mm`; 12h vs 24h (`hh` vs `HH`).
- Incorrect string comparison using `==` instead of `.equals()` in Java (reference equality), `==` vs `===` in JS/PHP (type coercion), `is` vs `==` in Python.
- Implicit type coercion / truthiness bugs (empty string, `0`, `"0"`, `null`, `NaN`).
- `null` vs empty vs missing treated differently across layers.
- Booleans received as strings (`"false"` is truthy).
- Epoch seconds vs milliseconds; timezone-naive timestamps.
- Floating point equality.
- Enums by ordinal rather than name.

### Dead / unreachable code (CWE-561, CWE-570, CWE-571)
- Unused functions, endpoints, flags, and commented-out code; may be a forgotten backdoor / debug endpoint / test credential, or evidence of a security check that never executes.
- Conditions that are always true/false; code after `return`.
- Unused imports of dangerous modules (hint at removed functionality).

### Unsafe or incorrect API use
- Ignoring return values / error codes (`chmod`, `setuid`, `Write`, `Close`, `verify()` returning false) (CWE-252, CWE-253).
- Deprecated or "unsafe" APIs; security-relevant APIs used with default (insecure) options.
- Timing-sensitive comparisons using `==`.
- `assert` used for security checks (stripped in optimised builds, e.g. `python -O`, Java without `-ea`).
- Security decisions in `Debug`-only / `#if DEBUG` code paths.

### Backdoors and malicious code (CWE-506, CWE-912)
- Hardcoded "magic" credentials/tokens/IPs/User-Agents granting access; obfuscated code (long encoded strings, `eval(base64...)`); unusual outbound connections; time-bombs; code that behaves differently depending on environment/hostname.

---

## Cloud, API and Modern App Specifics

### REST / GraphQL APIs
- GraphQL: introspection enabled in production, no depth/complexity/batching limits, field-level authorisation missing, aliases/batching to bypass rate limits, mutations without authorisation.
- Excessive data exposure, missing pagination limits, undocumented/shadow endpoints and old API versions still reachable (improper inventory).
- Verb/Content-Type confusion; JSON vs form vs XML parser differences.
- Rate limiting absent or trivially bypassed (header-based keys like `X-Forwarded-For`, per-IP only).

### WebSockets / messaging
- No auth on the upgrade / on each message; missing origin check (cross-site WebSocket hijacking); authorisation checked at connect but not per-message; unvalidated messages from queues/topics (trusting internal traffic).

### Serverless / cloud SDK usage
- Over-privileged IAM roles, secrets in environment variables/logs, unvalidated event sources, pre-signed URLs with long expiry or user-controlled keys / paths, bucket names from user input.

### Client-side (SPA / mobile)
- Secrets, API keys or business logic in shipped JS/APK/IPA; auth state decided by client flag; tokens in `localStorage`; source maps exposed in production.
- Mobile: insecure local storage, exported components / intents / URL schemes without validation, WebView with JS enabled and `addJavascriptInterface` / file access, missing/disabled cert pinning, logging of sensitive data, clipboard/screenshot exposure, backups enabled.

### AI / LLM integrations
- User/document content concatenated into prompts (prompt injection) with the model's output then trusted: executed as code/SQL/shell, rendered as HTML/Markdown (exfil via image URLs), or used to make tool calls with the user's/own privileges.
- Excessive agent permissions / tools; secrets in system prompts; no output validation; cross-tenant data in context/RAG stores.

---

## Quick Grep Starters

> Starting points only. They produce noise, but are quick for triage. Prefer Semgrep rules when available.

```bash
# Secrets
grep -rniE "(password|passwd|secret|api[_-]?key|token|private[_-]?key|BEGIN (RSA|EC|OPENSSH) PRIVATE)" --include=* .
# Dangerous sinks
grep -rnE "\b(eval|exec|system|popen|shell_exec|passthru|Runtime\.getRuntime|ProcessBuilder|child_process|subprocess)\b" .
# Weak crypto / randomness
grep -rniE "\b(md5|sha1|des|rc4|ecb)\b|Math\.random|java\.util\.Random|mt_rand" .
# TLS verification disabled
grep -rniE "verify\s*=\s*False|InsecureSkipVerify|rejectUnauthorized\s*:\s*false|TrustAll|ALLOW_ALL_HOSTNAME" .
# Debug / TODO markers
grep -rniE "TODO|FIXME|HACK|XXX|backdoor|debug\s*=\s*(true|1)" .
```

---

## Reporting Tips

- Cite a **CWE** and (where relevant) OWASP Top 10 / ASVS / API Top 10 reference. See the [CWE Top 25 Most Dangerous Software Weaknesses](https://cwe.mitre.org/top25/).
- Give the file and line, the data flow (source → sink), and a minimal exploit scenario. Mark whether it was **confirmed dynamically** or is **code-only**.
- Rate by exploitability × impact in the application's context (reachable? authenticated? what's behind it?). Note mitigating controls rather than silently dropping the finding.
- Recommend the *root-cause* fix (parameterise, allowlist, encode on output, central authorisation) rather than a blocklist patch.

---

## Analysis Tooling

| Tool | Purpose |
| --- | --- |
| [Semgrep](https://github.com/semgrep/semgrep) | Basically a regex engine that understands code structure; you can write custom rules for. Good for variant analysis once you find one bug. |
| Trufflehog | Secret scanning incl. git history and verification of live credentials |
| Gitleaks | Secret scanning of repos / history / pre-commit |
| SonarQube | Broad SAST + code-quality / complexity metrics |
| CodeQL | Query-based semantic analysis (data-flow / taint tracking); needs a buildable DB for compiled languages |
| OWASP Dependency-Check / `osv-scanner` / Trivy | Dependency and container vulnerability scanning (SCA) |
| Checkov / tfsec / KICS | IaC misconfiguration scanning |
| Hadolint | Dockerfile linting |

> [!tip]
> SAST output is a lead, not a finding. Always confirm reachability and exploitability manually. Tools miss logic and authorisation flaws, which is where the manual review earns its keep.

---

# Part 2: Technology-Specific Findings

> [!info] Adding a new technology
> Copy the template at the bottom of this section. Keep to findings that are **specific** to the technology (quirky defaults, dangerous APIs, framework footguns); put generic issues in Part 1.
> Tooling note: tools for compiled languages (Java, C#, Go, C/C++) often require a **built** version of the application, not just the source.

## Java

> A lot of Java tools often require a built version of the application, not just the source code.

**Tooling**: SpotBugs + Find Security Bugs, Semgrep, CodeQL, OWASP Dependency-Check, Error Prone.

- **String comparison with `==`** compares references, not value; use `.equals()` (a logic bug that can break auth/validation checks). Compare secrets using `MessageDigest.isEqual`.
- **Deserialisation**: `ObjectInputStream.readObject`, `XMLDecoder`, `XStream`, Jackson `enableDefaultTyping` / `@JsonTypeInfo(use = Id.CLASS)`, `SnakeYAML` `new Yaml().load` (use `SafeConstructor`), Kryo, Hessian. Look for gadget libs (Commons Collections, Spring, etc.).
- **XXE**: `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, `TransformerFactory`, `SchemaFactory`, `SAXBuilder` need `disallow-doctype-decl` / `ACCESS_EXTERNAL_*` set to `""`; the defaults are often unsafe.
- **Injection**: `Statement` vs `PreparedStatement`; JPA/Hibernate `createQuery` / `createNativeQuery` with concatenation; `${}` vs `#{}` in MyBatis; JNDI lookups with user-controlled names (Log4Shell-style, `InitialContext.lookup`); expression languages (SpEL `parseExpression`, OGNL, MVEL, EL); `ScriptEngine.eval`; `Runtime.exec(String)` tokenises on spaces.
- **Spring**: `@RequestBody` entities bound with all fields (mass assignment); `@PreAuthorize` only on some methods / not on internal calls (proxy self-invocation bypass); exposed Actuator endpoints (`/actuator/env`, `heapdump`, `jolokia`); `permitAll()` ordering in `HttpSecurity` matchers; trailing-slash / suffix pattern matching differences; CSRF disabled (`csrf().disable()`) on cookie-auth apps; Spring4Shell-style data binding on `class.*`; `@CrossOrigin("*")`.
- **Servlets / JSP**: `response.sendRedirect(param)`, `request.getRequestDispatcher(param)` (forward to arbitrary resource), `getParameter` values into headers, `<%= %>` unescaped output, `HttpServletRequest.getRequestURI` vs `getServletPath` path-matching bypass (`;jsessionid=`).
- **Logic bugs**: integer overflow is silent (no exception, use `Math.addExact` etc.); `long` → `int` narrowing casts; `SimpleDateFormat` is not thread-safe and `yyyy` vs `YYYY` bug; `String.toLowerCase()` / `toUpperCase()` without `Locale.ROOT` (Turkish locale); `Random` vs `SecureRandom`; `hashCode`/`equals` contract issues in security-relevant maps; `BigDecimal(double)` precision.
- **Crypto**: `Cipher.getInstance("AES")` defaults to **ECB**; `"AES/CBC/PKCS5Padding"` without MAC; static IVs; `MessageDigest` MD5/SHA-1; custom `TrustManager` / `HostnameVerifier` that accept everything.
- **Misc**: `Class.forName` / reflection with user input; `File` path building with `new File(base, userInput)` without `getCanonicalPath()` check; `ZipEntry.getName()` zip-slip; `Thread` / `ThreadLocal` data leaking between requests in pooled threads; `printStackTrace()` to the response; `System.getProperty`/`getenv` defaults for secrets; Java security manager is deprecated, so don't rely on it.

## Python

**Tooling**: Bandit, Semgrep, `pip-audit`, `safety`.

- **Deserialisation**: `pickle.load(s)`, `marshal`, `shelve`, `yaml.load` without `SafeLoader` (use `yaml.safe_load`, see also [[Python YAML deserialisation]]), `jsonpickle`, `dill`, `numpy.load(allow_pickle=True)`, `torch.load` (pickle based), `pandas.read_pickle`.
- **Execution**: `eval`, `exec`, `compile`, `input()` (py2), `os.system`, `subprocess(..., shell=True)`, `__import__`, `getattr` with user-controlled names, `importlib` with user input.
- **Format-string attribute traversal**: `"{0.__class__}".format(obj)` / `str.format(**user)` / f-strings from user templates leaking secrets (`{user.__init__.__globals__[SECRET]}`). Same for Jinja2 without a `SandboxedEnvironment`; `render_template_string` with user input (SSTI).
- **Frameworks**:
  - *Django*: `DEBUG=True`, `ALLOWED_HOSTS=['*']`, `mark_safe`, `|safe`, `extra()` / `RawSQL` / `raw()`, `@csrf_exempt`, `fields='__all__'`, hardcoded `SECRET_KEY` (signing → session/pickle RCE with the pickle serializer), `FILE_UPLOAD` settings, missing `permission_classes` in DRF (defaults to allow-any unless configured).
  - *Flask*: `app.run(debug=True)` (Werkzeug console RCE), hardcoded/weak `secret_key` (session forgery; client-side signed cookies), `send_file` / `send_from_directory` with user path, `render_template_string`.
  - *FastAPI*: missing dependencies-based auth on some routers; pydantic models accepting extra fields; `Depends` auth not applied on mounted sub-apps.
- **Logic**: `is` vs `==` (interning makes `is` work by accident for small ints/strings); mutable default arguments shared between calls (state leaking between users); `assert` removed under `-O`; `random` instead of `secrets`; `==` for secrets rather than `hmac.compare_digest`; `tempfile.mktemp` (race), `os.path.join` discards earlier parts if a later part is absolute (`os.path.join('/base', '/etc/passwd')`); `tarfile.extractall` / `zipfile` path traversal (use `filter='data'` in 3.12+); `requests`/`urllib` follow redirects and accept `file://` (urllib); `xml.etree` / `xml.dom` entity-expansion DoS (use `defusedxml`); `re` catastrophic backtracking; `int()` accepts Unicode digits and underscores, so validate formats strictly.

## JavaScript / TypeScript / Node.js

**Tooling**: `eslint-plugin-security`, Semgrep, `npm audit`, njsscan, retire.js.

- **Prototype pollution** (CWE-1321): recursive merge / `Object.assign` / `_.merge` / `_.set` / `$.extend(true)` with user-controlled keys (`__proto__`, `constructor.prototype`); leads to auth bypass, XSS gadgets or RCE. Use `Object.create(null)`, `Map`, or `hasOwnProperty` checks.
- **Type confusion**: query/body parsers produce arrays or objects (`?a[]=1`, `{"$gt": ""}`), `==` vs `===`, `typeof null === 'object'`, `parseInt` quirks / no radix, `NaN` comparisons, `Number("")` is `0`, `.length` on non-strings, `JSON.parse` of large ints losing precision (use BigInt/strings for IDs).
- **Execution**: `eval`, `new Function`, `vm` module (not a security sandbox), `child_process.exec` (shell) vs `execFile`, `require(userInput)`, `setTimeout("string")`.
- **Path/file**: `path.join` doesn't prevent traversal (check `path.resolve` result `startsWith` base + separator); `express.static` with `dotfiles`, symlinks; `res.sendFile` / `res.download` with user input.
- **Express/Koa/Nest**: missing `helmet`; `cors({origin: true})` / reflecting the origin with `credentials: true`; `trust proxy` misconfiguration; body parser limits missing; auth middleware ordering (routes registered *before* `app.use(auth)`); `cookie-session` / `express-session` default secret or `secure: false`; error handler leaking the stack in production (`NODE_ENV` unset); `res.redirect(req.query.x)`; `req.query` / `req.body` passed directly to Mongo/ORM; `Object.assign(model, req.body)`; ReDoS in route regexes; HTTP parameter pollution (`req.query.x` can be an array).
- **Front-end frameworks**: `dangerouslySetInnerHTML`, `href={userInput}` (`javascript:`), `v-html`, Angular `bypassSecurityTrust*` / `[innerHTML]`, server-side rendering state injected into `<script>` JSON without escaping `</script>`/`<!--`; secrets in `NEXT_PUBLIC_*` / `REACT_APP_*` / `VITE_*` env vars (shipped to the browser); `postMessage` without origin check; `localStorage` tokens; source maps in production.
- **Supply chain**: `postinstall` scripts, dependency confusion on scoped packages, unpinned `^` ranges, lockfile not committed, abandoned/typosquatted packages.
- **Crypto**: `Math.random()` for tokens (use `crypto.randomBytes`/`crypto.randomUUID`); `jsonwebtoken.decode` vs `verify`; `crypto.createCipher` (deprecated, no IV); `===` secret comparison (use `crypto.timingSafeEqual`).

## C# / .NET

**Tooling**: Roslyn analyzers / Security Code Scan, Semgrep, CodeQL, `dotnet list package --vulnerable`.

- **Deserialisation**: `BinaryFormatter`, `NetDataContractSerializer`, `SoapFormatter`, `LosFormatter`, `ObjectStateFormatter`, `JavaScriptSerializer` with type resolver, `Json.NET` `TypeNameHandling != None`, `XmlSerializer` with user-controlled types, `DataContractSerializer` with `KnownTypes`; ViewState without MAC / known `machineKey`.
- **Injection**: `SqlCommand` with concatenation; EF `FromSqlRaw` / `ExecuteSqlRaw` with interpolation (use `FromSqlInterpolated`); `Process.Start` with `UseShellExecute=true`; `XmlDocument` / `XmlReader` with `DtdProcessing.Parse` or default resolver on old frameworks (XXE); `XPathNavigator`; Razor `@Html.Raw`, `<%= %>` (vs `<%: %>`); `string.Format` with user format.
- **ASP.NET (Core)**: missing `[Authorize]` / using `[AllowAnonymous]` on controllers; default policy not set as fallback; `[ValidateAntiForgeryToken]` missing; model binding over-posting (use `[Bind]` / DTOs / `[BindNever]`); `app.UseAuthentication()` / `UseAuthorization()` / `UseCors()` ordering; `UseDeveloperExceptionPage` in prod; `AllowAnyOrigin` + `AllowCredentials`; open redirect through `Redirect()` vs `LocalRedirect()`; `ServerCertificateValidationCallback` / `DangerousAcceptAnyServerCertificateValidator`; `Path.Combine` drops previous segments if a later one is rooted; `Request.Form` vs `Request.Query` vs `Request[]` source confusion; `appsettings.json` / `web.config` secrets, `customErrors="Off"`, `debug="true"`, `validateRequest="false"`.
- **Logic**: `unchecked` overflow by default (`checked` context only on opt-in); `int` parse culture differences (`CultureInfo.CurrentCulture`, Turkish `i`: use `ToUpperInvariant` / `StringComparison.Ordinal`); `DateTime` kind/timezone; `==` on strings is value-equal but on `object` is reference-equal; `string.Equals` without `Ordinal` comparison; `System.Random` for security; `Guid.NewGuid()` is not guaranteed to be a CSPRNG token; non-constant-time compare (use `CryptographicOperations.FixedTimeEquals`).
- **Crypto**: `RijndaelManaged` / `AesManaged` with ECB/CBC and no MAC, `MD5CryptoServiceProvider`, `Rfc2898DeriveBytes` with low iteration count / SHA-1, `DES`, static IV.

## PHP

**Tooling**: PHPStan / Psalm (taint analysis), Semgrep, RIPS-style scanners, `composer audit`.

- **Type juggling**: `==` vs `===` (`"0e123" == "0e456"`, `0 == "abc"` before PHP 8, `"abc" == 0`, `null == false`), `in_array` / `array_search` without strict param, `strcmp` returning `null` on arrays (bypass with `param[]=`), `switch` loose comparison, `md5()` magic hashes, `hash_equals` for secrets.
- **Dangerous functions**: `eval`, `assert` (string), `create_function`, `preg_replace` with `/e`, `system`/`exec`/`shell_exec`/`passthru`/`popen`/backticks, `unserialize` (POP chains, `phar://` deserialisation via file functions), `extract()`, `parse_str` without result param, `$$var` variable variables, `include`/`require` with user input (LFI/RFI: `allow_url_include`), `file_get_contents`/`fopen` with URLs (SSRF) and `php://filter`, `move_uploaded_file` / `$_FILES['x']['name']` trust, `mail()` header injection, `extension` checks via `pathinfo` only, `htmlspecialchars` without `ENT_QUOTES` / charset, `mysql_*` (deprecated), `addslashes` as SQL escaping.
- **Config**: `display_errors=On`, `register_globals` (legacy), `allow_url_fopen/include`, `disable_functions` missing, `open_basedir`, `expose_php`, upload dirs executable, `.htaccess` reliance, `phpinfo()` pages, `composer.json` / `vendor/` / `.env` / `.git` in the web root.
- **Laravel**: `APP_DEBUG=true` (Ignition RCE history), `APP_KEY` leaked (cookie/session deserialisation RCE), `$guarded = []` / `$fillable` missing (mass assignment), `{!! !!}` in Blade, `DB::raw` / `whereRaw` / `orderByRaw` concatenation, routes outside auth middleware, `Storage::` / `response()->download()` user paths, policy/gate not applied on all controller methods.
- **WordPress**: missing `current_user_can` + `check_ajax_referer` / nonce in `admin-ajax`/REST handlers, `$wpdb->query` without `prepare`, unescaped `esc_*` output, `register_rest_route` with `permission_callback => '__return_true'`, `wp_ajax_nopriv_*` handlers.

## Go

**Tooling**: `gosec`, `staticcheck`, `govulncheck`, Semgrep, CodeQL.

- `html/template` vs `text/template` (the latter doesn't escape); `template.HTML` / `template.JS` / `template.URL` casts bypass escaping.
- `crypto/rand` vs `math/rand`; `InsecureSkipVerify: true`; `http.Client` without a `Timeout` (DoS); missing `http.MaxBytesReader` / `ReadHeaderTimeout` (Slowloris); `defer` in loops leaking resources; `io.ReadAll` of unbounded bodies.
- `exec.Command("sh", "-c", userInput)`; `filepath.Join` with `..` (use `filepath.Clean` + prefix check, or `os.Root` in 1.24+); `http.ServeFile` / `http.Dir` serving more than intended; `zip` / `tar` slip.
- **Integer handling**: silent overflow/wraparound with no panic; `int` size is platform dependent; unsafe conversions (`int` → `int32`, `uint`); slice bounds panics from unvalidated indexes; `strconv.Atoi` accepts signs.
- **Concurrency**: data races on maps (panics) / shared state, goroutine leaks, loop-variable capture (pre 1.22), `sync.Mutex` copying, TOCTOU on files.
- `unsafe` / `cgo` usage; ignored `error` returns (`_ = ...`), `err` shadowing in nested scopes leading to unchecked failure; `nil` interface vs nil pointer gotchas; `context` cancellation not respected; `encoding/json` case-insensitive field matching and duplicate-key handling differs from other parsers (parser differential); unknown fields accepted unless `DisallowUnknownFields`.

## Ruby / Rails

**Tooling**: Brakeman, bundler-audit, Semgrep.

- `Marshal.load`, `YAML.load` (use `safe_load`), `eval`, `send` / `public_send` / `constantize` / `const_get` with user input, `open("|cmd")` / `Kernel#open` with user strings, backticks/`system`.
- Mass assignment: `params.permit!`, `attr_accessible` removal, missing strong params; `find_by_sql` / `where("... #{}")` / `order(params[:x])` / `pluck` with raw strings; `html_safe` / `raw` / `<%== %>`; `redirect_to params[:url]`; `protect_from_forgery` missing / `skip_before_action`; `secret_key_base` leaked (cookie deserialisation RCE); `send_file` path; `before_action` auth filters with `only/except` lists missing routes; `render params[:x]` (template/file rendering); `Regexp` anchors `^`/`$` match per-line (use `\A` / `\z`).

## Angular (SPA)

> Angular is secure by default for template output (contextual auto-escaping), so findings mostly come from **opting out** of its protections, from trusting the client, and from what gets shipped to the browser. Remember the SPA is entirely attacker-readable and attacker-modifiable: every client-side check is only UX, and the real controls must exist on the API.

**Tooling**: Semgrep (TypeScript/Angular rules), `eslint-plugin-security` + `@angular-eslint/template` rules, `npm audit` / `osv-scanner`, retire.js, Gitleaks / Trufflehog on the repo and the built bundle, `source-map-explorer` (to see what's in the bundle). Needs `npm ci` for SCA; the production build output is worth reviewing too.

### XSS and sanitisation bypasses (CWE-79)
- **`DomSanitizer.bypassSecurityTrust*`** (`Html`, `Script`, `Style`, `Url`, `ResourceUrl`): grep for every call. Any user-influenced value passed in is XSS. Check the data's origin, including values from the API, router params, `localStorage`, `postMessage`, and CMS/rich-text content.
- **`[innerHTML]`** is sanitised by Angular, but sanitisation strips content (`<style>`, `style=` attributes, SVG) which developers "fix" by wrapping in `bypassSecurityTrustHtml`. That is where the vulnerability appears.
- **Direct DOM access** bypasses Angular's protections entirely: `ElementRef.nativeElement.innerHTML`, `Renderer2.setProperty(el, 'innerHTML', ...)`, `document.write`, `insertAdjacentHTML`, `outerHTML`, `eval`, `new Function`, `DOMParser` output inserted raw, jQuery or other libs mixed in (`$(...).html()`).
- **Dynamic URLs in bindings**: `[href]`, `[src]`, `[routerLink]`, `window.location = ...`, `window.open(...)` with user data allowing `javascript:` URLs. Angular sanitises `[href]`, but not `window.location` assignments, and `bypassSecurityTrustUrl` removes the check.
- **Template injection (CWE-1336)**: user input compiled as an Angular template (`@Component({ template: userString })`, JIT `Compiler.compileModuleAndAllComponentsSync`, `ViewContainerRef.createComponent` from user-controlled strings, `new Function`). Interpolation `{{ }}` is evaluated, so expression injection becomes XSS. Mostly a risk with JIT/legacy AngularJS (see below).
- **Server-side rendering / SSR (Angular Universal / `@angular/ssr`)**: state embedded in the HTML (`TransferState`) with unescaped `</script>`; SSR requests using the **host header** to build URLs (host header injection / cache poisoning); SSR server having access to cookies/tokens and internal services (SSRF through `HttpClient` calls with user-controlled URLs); shared singleton state leaking between users' requests.
- **Third-party markup**: Markdown / rich-text editor libraries (`ngx-markdown`, `ngx-quill`, `ckeditor`, `tinymce`) with their sanitiser disabled or HTML allowed (`[disableSanitizer]`), `ngx-markdown`'s `sanitize` setting; charting / PDF / map libs rendering user-supplied HTML tooltips.
- **Legacy AngularJS (1.x)** still present (look for `angular.module`, `ng-app`, `ng-bind-html`, `$sce.trustAsHtml`, `$compile`, `$eval`): old sandbox escapes make **any** reflected input inside an `ng-app` scope a possible XSS (client-side template injection). The framework is EOL. Report it as a component risk.
- **CSP** (CWE-693): missing `Content-Security-Policy` or one relying on `'unsafe-inline'` / `'unsafe-eval'` (JIT compilation needed `unsafe-eval`; AOT doesn't). Angular supports nonce through `ngCspNonce` / the `CSP_NONCE` token, so check it's applied. Also check `Trusted Types` support (`angular#...` policy) isn't disabled.

### Auth, tokens and session storage
- **Token storage** (CWE-922): JWT/access/refresh tokens in `localStorage` / `sessionStorage` / IndexedDB are readable by any XSS. Prefer `HttpOnly; Secure; SameSite` cookies set by the backend (BFF pattern). If tokens are in storage, assess how likely XSS is and rate accordingly. Look at where else tokens leak (`console.log`, URL query/fragment, NgRx/state devtools, error reporting such as Sentry).
- **Route guards are not security**: `CanActivate`, `CanActivateChild`, `CanMatch`, `CanLoad`, resolvers and `*ngIf="isAdmin"` only hide the UI. They're bypassable by calling the API directly, editing local state, or tampering with the JS. Confirm **every API endpoint** enforces authz server-side. `CanLoad` also doesn't stop the lazy module being downloaded (use `CanMatch` and don't put secrets in the lazy bundles).
- Roles/permissions decided from **client-decoded JWT claims** (`jwt-decode`), unverified, or from a user-editable object in storage (`localStorage.setItem('role', 'admin')`).
- Guards that **fail open**: `canActivate` returning `true` on error / when an observable errors/completes without emitting / when the user is `null` during initialisation (race between the auth init and the router). Also guards that return a `Promise`/`Observable` that is never awaited properly.
- Auth state restored from storage at startup without server validation; no handling of expiry; token not cleared on logout (including NgRx/Akita/signal stores and caches); refresh-token logic accepting any 401, causing loops, or storing refresh tokens in JS-accessible storage.
- **OAuth/OIDC in the SPA** (`angular-oauth2-oidc`, `angular-auth-oidc-client`, `@azure/msal-angular`, `keycloak-angular`): implicit flow rather than Authorization Code + PKCE; `strictDiscoveryDocumentValidation: false`; `disableNonceCheck`/missing `state` checks; `requireHttps: false`; `skipIssuerCheck`; `skipSubjectCheck`; wildcard/loose `redirectUri`/`postLogoutRedirectUri`; tokens attached to **every** outgoing request including third-party domains (`sendAccessToken: true` with a broad `allowedUrls`); silent refresh iframe issues (`X-Frame-Options` conflicts, `postMessage` origin).
- **HTTP interceptors**: attaching the auth header to all requests regardless of host (token leakage to 3rd parties); interceptors that swallow errors and mask 401/403; retry interceptors replaying non-idempotent POSTs; logging interceptors that log request bodies/tokens; error interceptors that display raw server error messages (`error.message` rendered).

### CSRF and cookies
- Angular's `HttpClient` has built-in XSRF support (reads the `XSRF-TOKEN` cookie → sends `X-XSRF-TOKEN`) but **only for same-origin, non-GET/HEAD requests**, and only when the server issues the cookie and validates the header. Check `withXsrfConfiguration` / `HttpClientXsrfModule` isn't disabled, the server really validates the header, and that cookie-authenticated apps aren't relying on it alone for cross-origin APIs (use `SameSite`).
- `withCredentials: true` on cross-origin requests paired with a permissive server CORS policy.
- Absolute API URLs built from user input or from a query param (`?api=`), see Config below.

### Client-side secrets, configuration, and information exposure (CWE-200, CWE-798)
- **Everything in `environment.ts` / `environment.prod.ts` / `assets/config.json` / `index.html` is public** once built. Look for API keys with write scope, client secrets, private keys, DB/backend URLs for internal services, admin credentials, feature-flag/entitlement secrets, `SECRET`, `password`, `Authorization: Basic ...`. Public identifiers (Google Maps key with referrer restrictions, OAuth client ID) are fine if properly restricted; check restrictions.
- **Source maps** shipped to production (`"sourceMap": true` in the production configuration, `.map` files deployed): reveals original TypeScript, comments, internal URLs and logic. Also verify build config (`optimization`, `buildOptimizer`, and that `--configuration production` is what's deployed; `ng serve` / dev builds exposed).
- `enableProdMode()` missing / dev-mode (`ng.probe`, Angular DevTools exposing state/`ng.getComponent` in production, `isDevMode()` branches enabling debug features).
- Runtime config fetched from `assets/config.json` or query string that changes the API base URL / auth server: tamperable (open redirect, token theft to attacker API). If config can be overridden via URL params or `localStorage`, that's a finding.
- **Business logic, pricing, entitlements, feature flags, validation and "hidden" admin/test routes** shipped in the bundle. Search the bundle for `/admin`, `debug`, `test`, `mock`, `TODO`; list routes in `*-routing.module.ts` / `app.routes.ts` and compare to server-side controls (hidden ≠ protected). Look for leftover mock services/`HttpClientTestingModule`/`in-memory-web-api` in production code.
- **Sensitive data in the URL**: tokens/IDs/PII in route params, query strings or fragments are logged by proxies, in browser history, and sent via `Referer` (set `Referrer-Policy`); `PathLocationStrategy` vs `HashLocationStrategy` implications for auth callbacks.
- Sensitive data in **client state** (NgRx store, services, `localStorage`, IndexedDB, service-worker caches) that outlives the session or is shared on a shared computer; Redux/NgRx devtools enabled in prod; `console.log` of tokens/PII/API responses; analytics / error trackers (Sentry, GA, Hotjar/session replay) capturing sensitive fields, form values or URLs, and third-party scripts in `index.html` without Subresource Integrity (SRI).
- Service workers (`@angular/service-worker`, `ngsw-config.json`): caching authenticated API responses (`dataGroups`) that then persist after logout or are served to another user; overly broad caching of sensitive routes.

### Access to backend and API-facing issues
- **Excessive data exposure**: components receive the whole API object and just don't render some fields. They're still visible in the network tab. Fix is server-side.
- Client-side **validation only** (`Validators.*`, template-driven `required`, `maxlength`): needs equivalent server validation. Reactive forms values built into API requests without server-side checks; hidden/disabled inputs (`[disabled]`, `readonly`) can be edited, so the server must not trust them.
- **IDs/roles/prices/tenant IDs sent from the client** that the server then trusts (see IDOR / mass assignment in Part 1). Look at the `HttpClient` service layer to enumerate all API calls and the parameters sent: it's a great map of the backend attack surface for the API review.
- **`HttpClient` URLs built by string concatenation** from user input (`this.http.get('/api/files/' + name)`): path manipulation against the API (`../`, `%2e%2e`, `?` / `#` injection changing the endpoint), SSRF if the backend proxies it. Use `HttpParams` / encode path segments with `encodeURIComponent`.
- `HttpClient` `responseType` / JSONP: `HttpClientJsonpModule` / `jsonp()` calls (executes remote scripts, legacy; only to trusted APIs).
- **GraphQL / WebSocket clients** (Apollo, `rxjs/webSocket`, Socket.IO): token in the URL query string (logged), no re-auth on reconnect, `ws://` over plaintext, missing origin checking server-side.
- **Open redirects** (CWE-601): `router.navigateByUrl(returnUrl)`, `router.navigate([param])`, `window.location.href = queryParam`, `[href]="returnUrl"` after login using a `returnUrl`/`redirect`/`next` query param. `navigateByUrl('//evil.com')` is treated as a relative path by the router, but `window.location` / `location.assign` aren't. Check the `returnUrl` is validated against an allowlist.
- **`postMessage`** handlers (`window.addEventListener('message')` / `@HostListener('window:message')`) without `event.origin` validation, and `postMessage(data, '*')` sending sensitive data; iframes/embedded Angular elements with `allow-same-origin allow-scripts` sandbox together; clickjacking (`X-Frame-Options` / `frame-ancestors` must be set by the **server**; a `<meta>` CSP doesn't support `frame-ancestors`).

### Router and application logic
- **Deep links / parameters** (`ActivatedRoute.snapshot.params`, `queryParams`, `fragment`, `data`) used as trusted input: into `[innerHTML]`, `bypassSecurityTrust*`, HTTP URLs, `eval`, file/URL loaders, or `iframe [src]` (`bypassSecurityTrustResourceUrl` with a user URL = XSS/phishing/clickjacking).
- **Wildcard / unprotected routes**: routes registered without guards (check lazy-loaded `loadChildren` / `loadComponent` children inherit protection: `canActivateChild` / guards on the parent only apply to children in some configurations; don't assume), a missing `**` wildcard to a safe page, or routes that expose debug/admin tooling.
- **`*ngIf` / `@if` and `[hidden]` / CSS** used as "security": content still in the DOM (`[hidden]`, `display:none`) or in the bundle.
- **Race conditions on init** (`APP_INITIALIZER`, `ngOnInit`): UI or requests proceed before auth/config has loaded; data from the previous user shown after account switch because of cached services (providedIn: 'root' singletons are not reset on logout).
- **Dependency injection scope**: sensitive state in root-provided singletons shared across tabs/sessions (e.g. the previous user's data after logout without a hard reload).
- **Subscription/memory leaks** (RxJS) leading to unbounded growth / repeated actions (e.g. duplicated handlers on `window` events firing twice => double submit); unhandled `catchError` returning `of(true)` / `EMPTY` that silently converts failures into success (fail-open).
- **Client-side file handling**: `FileReader`/`URL.createObjectURL` of user files rendered in `<iframe>`/`<object>`/`<embed>` or opened with `window.open`; blob URLs for HTML (XSS in the app's origin); file-type checks via `file.type`/extension only (client-controlled); drag-and-drop of URLs; downloaded filenames from the server inserted in `a[download]`.
- **Locale / i18n**: translation files or ICU messages loaded from user-influenced locations or containing HTML rendered with `[innerHTML]` / `translate` pipes with HTML parameters (`ngx-translate` with `[innerHTML]="'KEY' | translate"` and interpolated user params = XSS); locale-sensitive comparisons (`toLowerCase()` Turkish-i) used for security checks (usernames/emails, role names).

### Build, dependencies and supply chain
- Old Angular major versions / EOL, `@angular/*` packages not matched in version, known CVEs in `@angular/core`, `@angular/compiler`, `@angular/platform-server`, `@angular/common` (check `npm audit`, GitHub advisories: past issues include i18n/XSS, SSR/SSRF and sanitiser bypasses).
- Huge transitive trees, abandoned UI libs (`ngx-*`), packages loaded from CDNs without SRI (`<script src="https://cdn...">` in `index.html`) or from `http://`.
- `package.json` scripts (`postinstall`), `.npmrc` with tokens committed, `npm` registry configuration allowing dependency confusion on private `@scope` packages; no lockfile / floating `^`/`~` ranges.
- `angular.json`: `allowedCommonJsDependencies`, `budgets` disabled, `serviceWorker`, `extractLicenses`, `sourceMap`, `optimization: false`, `outputHashing: none` in production configurations; `proxy.conf.json` / `ng serve --disable-host-check` / `--host 0.0.0.0` accidentally used for deployment (dev-server `allowedHosts`/host-check bypass; Vite/webpack dev server exposure).
- `tsconfig` `strict` disabled (`strict: false`, `noImplicitAny: false`, `strictTemplates: false`, `strictNullChecks`): increases `any`-typed data from the API being used unchecked and template type errors that mask bugs. Heavy use of `any`, `as` casts and `@ts-ignore` / `// @ts-expect-error` / `$any()` in templates around data handling.
- Server hosting the SPA: SPA fallback rewriting all unknown paths to `index.html` (check API paths/`.map`/static files aren't masked/exposed), directory listing, `.git`/`.env`/`*.map` accessible, missing security headers (CSP, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, HSTS), cache headers on `index.html` / `config.json` / authenticated responses, permissive CORS on the API (see Part 1).

### Quick Angular grep starters
```bash
# Sanitiser bypasses and raw DOM sinks
grep -rnE "bypassSecurityTrust|\[innerHTML\]|innerHTML|outerHTML|insertAdjacentHTML|document\.write|nativeElement|Renderer2|\.setProperty\(|\\\$any\(" src/
# Dynamic code / compilation / legacy AngularJS
grep -rnE "\beval\(|new Function|Compiler|compileModule|\\\$sce|trustAs|ng-bind-html|\\\$compile" src/
# Token storage and logging
grep -rnE "localStorage|sessionStorage|indexedDB|console\.(log|debug)|document\.cookie" src/
# Navigation / redirect / messaging sinks
grep -rnE "window\.location|location\.(href|assign|replace)|window\.open|navigateByUrl|postMessage|addEventListener\('message'|window:message" src/
# Guards, auth config and OIDC loosening
grep -rnE "canActivate|canMatch|canLoad|strictDiscoveryDocumentValidation|disableNonceCheck|skipIssuerCheck|requireHttps|sendAccessToken|allowedUrls|withCredentials" src/
# Secrets / config shipped to the client
grep -rniE "api[_-]?key|secret|password|token|apiUrl|client[_-]?secret" src/environments src/assets
# Build config risks
grep -nE "sourceMap|optimization|outputHashing|budgets|serviceWorker" angular.json
```

## C / C++

See *Memory Safety* in Part 1 for the core classes. Language-specific extras:

**Tooling**: Clang Static Analyzer / `clang-tidy`, Cppcheck, CodeQL, Coverity, compiler warnings (`-Wall -Wextra -Wformat-security`), ASan / UBSan / MSan, fuzzers (AFL++, libFuzzer).

- Missing hardening: no stack canaries / PIE / RELRO / `_FORTIFY_SOURCE` / NX / CFG; check build flags.
- `strncpy` / `strncat` / `snprintf` misuse (size semantic differences, no NUL termination), `sizeof(ptr)` vs `sizeof(*ptr)`, `sizeof` of array params (decays to pointer), signed `char` sign extension, `memcmp` for secrets (non-constant time), `rand()`, `tmpnam` / `mktemp`, `setuid` ordering / return not checked, `system()` / `popen` with env/PATH, `LD_PRELOAD` / DLL search order hijacking, RAII/ownership problems, `std::string` → `c_str()` lifetime, `vector` iterator invalidation, `delete` vs `delete[]`, uninitialised members, undefined behaviour optimised away (signed overflow, null check after deref).
- Windows: unquoted service paths, `LoadLibrary` without full path, weak ACLs on created objects, `MultiByteToWideChar` size mistakes (bytes vs chars).

## Rust

- `unsafe` blocks / FFI boundaries (soundness of invariants), `transmute`, raw pointers, `from_raw_parts`, `get_unchecked`, `MaybeUninit`; `unwrap()` / `expect()` / index panics on untrusted input (DoS); integer overflow wraps in **release** builds (no panic) unless `overflow-checks` enabled; `as` casts truncate silently; `Command::new` argument injection; `mem::forget` / leaks; deserialisation with `serde` untagged/`deny_unknown_fields` absence; `cargo audit` / `cargo deny`.

## SQL / Databases

- Dynamic SQL inside stored procedures (`EXEC(@sql)`, `sp_executesql` with concatenation, `EXECUTE IMMEDIATE`), `SECURITY DEFINER` / `EXECUTE AS OWNER` privilege escalation, over-privileged application DB accounts (`sa`, `root`, `db_owner`, `GRANT ALL`), no row-level security in multi-tenant schemas, `xp_cmdshell` / `LOAD_FILE` / `INTO OUTFILE` / `COPY ... PROGRAM` availability, default accounts, unencrypted connections, secrets in connection strings, missing constraints enabling race-condition abuse (need unique indexes / transactions with correct isolation levels).

## Shell scripts (bash / PowerShell)

- Unquoted variables (word splitting / globbing), `eval`, `source` of untrusted files, `curl | bash`, predictable `/tmp` files (`mktemp` needed), missing `set -euo pipefail`, `$(...)` of user data, `rm -rf $VAR/` with empty `VAR`, argument injection (use `--`), reliance on `$PATH`, secrets in process args (visible in `ps`) / history / logs.
- PowerShell: `Invoke-Expression`, `-ExecutionPolicy Bypass`, `Start-Process` with concatenated args, plaintext `ConvertTo-SecureString -AsPlainText`.

## Template: add a new technology

```markdown
## <Language / Framework / Product>

**Tooling**: <SAST / SCA / linters that support it, and whether a build is required>

- **Dangerous APIs / sinks**: ...
- **Insecure defaults / config**: ...
- **Framework-specific bypasses and footguns**: ...
- **Language quirks that cause silent logic bugs**: ...
- **Notable CVEs / patterns worth recognising**: ...
- **Grep / Semgrep starters**: ...
```
