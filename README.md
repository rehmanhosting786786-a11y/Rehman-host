# REHMAN HOSTING Bot Hosting — Railway / GitHub

All deployment files are in the repository root. No folders need to be created manually.

## 1) Configure the bot in source

Open `config.py` and edit these values before uploading:

- `BOT_TOKEN` — Telegram token for the REHMAN HOSTING hosting bot (prefer a Railway service variable; `config.py` is a fallback)
- `FAMGATEWAY_API_KEY` — your FamGateway API key
- `FAMGATEWAY_API_URL` — defaults to `https://famgateway.in/`
- `WORKER_POOL_SIZE` — defaults to 50 (maximum 50)
- `AUTO_RESTART` — `True` enables hosted-bot auto-restart
- `STORAGE_DIR` — defaults to `/app/storage`

For production, set `BOT_TOKEN` and `FAMGATEWAY_API_KEY` as Railway service variables; they take precedence over `config.py`. Optional variables include `FAMGATEWAY_API_URL`, `UPI_ID`, `STORAGE_DIR`, `WORKER_POOL_SIZE`, and `AUTO_RESTART`. The admin panel's **Edit Env → REHMAN HOSTING** option can still update the source configuration as a fallback.

**Security:** `config.py` contains private credentials after you edit it. Make the GitHub repository **Private**. Never publish your bot token or payment API key in a public repository. If a secret is exposed, rotate it immediately.

## 2) Upload to GitHub

1. Extract this ZIP.
2. Create a **Private** GitHub repository.
3. Upload the contents of this ZIP directly into the repository root. Do not upload the ZIP as one file.
4. Confirm `main.py`, `config.py`, `requirements.txt`, `Procfile`, `railway.toml`, `.gitignore`, and this README are all at the top level.

## 3) Deploy on Railway

1. Create a Railway project and choose **Deploy from GitHub repo**.
2. Select the private repository.
3. Add a Railway Volume once in the service Settings → Volumes and set its mount path to `/app/storage` (must match `STORAGE_DIR` in `config.py`). Railway does not let an application create/attach its own Volume.
4. Deploy. On startup, REHMAN HOSTING creates the required folders, uses `/app/storage` for the database, hosted source, pending uploads, logs and virtual environments, and warns in the Railway logs if the Volume mount is not detected. The process runs as a worker and does not require a public domain or web port.

The volume preserves the database, subscriptions, pending uploads, hosted source, logs, and per-bot virtual environments across redeploys/restarts.

## Runtime notes

- Python dependencies install from `requirements.txt`.
- Hosted Python bots use isolated virtual environments under the persistent volume.
- Node.js, PHP, Ruby, Go, Go/Java single-source projects, Java (including direct `.jar` uploads), and Rust hosted apps require their respective runtimes/toolchains to exist in the Railway image; this package does not guarantee those runtimes are installed.
- Telegram's standard Bot API file-download limit is enforced at 20 MB per source upload. ZIP extraction is separately limited by `MAX_ZIP_FILES` and `MAX_UNPACKED_MB` (512 MB by default).
- `WORKER_POOL_SIZE=50` sets the inspection-agent worker-pool maximum; it does not guarantee 50 resource-heavy hosted bots can run within Railway RAM/CPU limits.
- FamGateway live checkout still depends on the correct API endpoints, credentials, account configuration, and provider responses. Setting the base website URL alone does not prove payment integration is live.

## Admin

Owner/admin ID: `8178629769` (`@dexycpm`).


## Automatic deployment repair (updated)

REHMAN HOSTING now performs static preflight checks before dependency installation. For Python
projects it removes safe upload-format noise (UTF-8 BOM / outer Markdown fences),
checks Python syntax, combines declared requirements with statically discovered imports,
and creates `requirements.generated.txt` when no requirements file was supplied.
For Node projects it discovers common `require()` / `import` dependencies and installs
missing packages, while preserving a backup if `package.json` contains invalid JSON.
Startup failures include a short log excerpt with the supplied bot token redacted.

These repairs are best-effort, not a guarantee that arbitrary source code can be made
correct. Syntax or logic defects that cannot be safely inferred are reported for the
source owner to fix. Native system packages, private registries, unavailable services,
unsupported runtimes, and incompatible application logic may still prevent deployment.

## Coordinated deployment agents (50)

`deployment_agents.py` registers and executes 50 source-inspection agents through the
same deployment coordinator and the configured maximum-50 shared worker pool (no
second agent executor is created). The agents
cover archive integrity, runtime and entrypoint detection, Python/Node/PHP/Ruby/Go/
Java/Rust dependency manifests, environment and Telegram configuration, startup
readiness, and threat indicators (credential theft, keylogging, ransomware, miners,
reverse shells, obfuscation, suspicious network activity, persistence and privilege
escalation). Their structured findings are written to the per-deployment log. Threat
indicators stop automated deployment and require owner review; heuristic matches are
not a definitive malware verdict.

The `BotTokenValidationAgent` performs a fresh Telegram `getMe` check immediately
before deployment and checks the immutable Telegram bot ID captured during upload. Users
can rotate a hosted bot token from its **Change Token** menu; the replacement is
validated against the same bot identity before the encrypted credential is updated and
the hosted process is restarted. The `DependencyFinderAgent` participates in source inspection;
`DependencyInstallerAgent` invokes the existing runtime-specific installer after
preflight. Python imports are discovered with AST analysis when requirements are
missing or incomplete, and Node imports are inspected when package metadata is
missing or incomplete.

## Credential handling

Hosted bot tokens are encrypted in SQLite with Fernet. The encryption key is stored
with mode 0600 in the private persistent storage volume as `.rehman-hosting_token.key`, or
can be supplied through `REHMAN HOSTING_TOKEN_ENCRYPTION_KEY`. Keep the Railway Volume
attached and back up the key securely: losing it makes encrypted stored tokens
unrecoverable. Legacy plaintext token rows are encrypted during database startup.
The hosted process receives the validated token through its private process
environment; the supplied token is not written into `.rehman-hosting.env` or source code.

## Operational limitations

The 50 agents are concurrent inspection workers, not 50 independent hosted-bot
process slots. Failed hosted processes use plan-gated exponential restart backoff with a
five-attempt circuit breaker; a stable run resets the counter. Payment fulfilment checks
order identity and paid amount, then commits the payment state, plan update, and ledger
record in one SQLite transaction. Agent orchestration runs outside the shared worker pool while all 50
inspection tasks use that one shared pool, avoiding nested-pool starvation during
concurrent deployments. Railway CPU/RAM quotas still constrain hosted workloads. Static
analysis and automated dependency installation are best-effort: they cannot safely
repair arbitrary application logic, infer private package credentials, create
external services, or guarantee compatibility with every runtime. Deployment is
reported successful only after the process passes the startup check.


## Logs and credential redaction (updated)

The user and admin **Logs** buttons use the same access-checked log delivery path.
Short output is shown in Telegram; longer output is sent as a temporary text file so
Telegram's message-length limit cannot break the button. Temporary exports are deleted
after sending. Log views redact the owner's stored Telegram token and token-shaped
strings. Hosted process stdout/stderr is drained by a background reader and redacted
before it is written to persistent log files. The hosting bot token can be supplied as
the Railway `BOT_TOKEN` service variable, taking precedence over the `config.py` value.
The startup restore path decrypts stored credentials before restarting hosted processes.
User messages containing syntactically valid bot tokens are deleted on a best-effort basis
after receipt; Telegram may reject deletion depending on chat/API behavior.


## Important execution-isolation warning

Uploaded applications run as child processes inside the same Railway service/container as
REHMAN HOSTING. Process groups and environment-variable separation are used, but this is not a
per-customer container, VM, seccomp, or OS-level sandbox. The static threat scanner is
heuristic and is not a security boundary. Only approve source code you trust; use separate
services/containers for mutually untrusted customers.


## Latest reliability pass

SQLite access now uses an explicit connection context manager that commits or rolls
back and closes each connection, avoiding a connection/file-descriptor leak during
long-running bot operation. Numeric Railway settings are validated at startup with
clear configuration errors and safe bounds. Admin Start/Restart/Auto-Fix actions now
report the actual process-start result and attach recent logs when startup fails.
The process watcher now performs child-process polling and lifecycle-lock work in
worker threads rather than blocking the Telegram event loop. Manual stop intent is
tracked so a deliberate stop is not mistaken for a crash and automatically restarted.


## Upload-first Telegram token validation

The hosting flow requests the project file before requesting a Telegram bot token. REHMAN HOSTING scans supported source files and bounded ZIP contents for token-shaped candidates, then validates candidates against Telegram's `getMe` endpoint. If exactly one candidate is authenticated, it is selected automatically. If no candidate is found, candidates are invalid, or multiple valid tokens are present, the user is prompted for the intended bot token after upload; the uploaded file is retained until the token is validated. `/cancel` removes the retained temporary upload. Token-shaped text alone is never treated as proof of validity.


## Automatic Python missing-module recovery

Python deployments are installed into a per-bot virtual environment under the configured
persistent storage volume. REHMAN HOSTING scans Python source files and declared requirements
before launch. If startup still exits with a `ModuleNotFoundError`, REHMAN HOSTING reads the
latest traceback, maps common import names to their PyPI distribution names (for
example `cv2` to `opencv-python` and `yaml` to `PyYAML`), installs the missing package
into that bot's virtual environment, and retries startup. Recovery is bounded to three
attempts per deployment and is logged. Standard-library and project-local modules are
not sent to pip. This mechanism handles identifiable missing-import errors; it cannot
automatically repair arbitrary application logic, incompatible APIs, unavailable
packages, or operating-system dependencies.


## V5 security review and runtime monitoring

- Owner approval explicitly acknowledges low-confidence obfuscation/dynamic-execution heuristic warnings; these are recorded in deployment logs and the audit table.
- High-risk indicators (credential theft, keylogging, ransomware, cryptomining, reverse shells, suspicious credential exfiltration, persistence, and privilege escalation) remain hard deployment blocks even after owner approval.
- The watcher records process-tree telemetry every 60 seconds: process/child count, CPU, RSS memory, thread count, open-file-handle count, and network socket counts. Application stdout/stderr continues to be captured with credential redaction.
- This is operational telemetry, not a kernel-level sandbox or complete syscall/file/network-payload audit. Use a separate isolated container/VM for untrusted code; Railway's shared service container does not provide per-upload isolation by itself.


## Access approval
New Telegram users request access from /start. Both configured admins receive approval controls. Existing accounts are migrated as approved. Admins can grant or revoke access with `/adduser USER_ID` and `/removeuser USER_ID`.
