# SEDMS — Secure Electronic Document Management System

CSC 311 project using Flask with Jinja templates, HTML/CSS/vanilla JavaScript, SQLite, and private server-side document storage. Phases 0–6 provide the approved foundation, authentication/access control, document management, system administration, search/retrieval, owner operations, and UI polish. Phase 7 hardening and handover is complete. No public deployment has been performed.

## Requirements and Windows setup

- Windows 10/11, PowerShell, Python 3.10 or newer.
- Install from the project directory:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m pip install -r requirements-dev.txt
Copy-Item .env.example .env
```

Generate a private secret and save it only in `.env`:

```powershell
$secret = python -c "import secrets; print(secrets.token_urlsafe(48))"
(Get-Content .env) -replace '^SECRET_KEY=.*$', "SECRET_KEY=$secret" | Set-Content .env
Remove-Variable secret
```

Never commit `.env`. The application refuses to start with a missing, short, placeholder, or obviously weak secret. In production, provide `SECRET_KEY` directly through the service process environment or an operating-system secret manager. A secret supplied only by `.env` is not accepted for production.

Initialize the database and seed default categories, then securely create the first System Administrator using hidden password prompts:

```powershell
flask --app run.py init-db
flask --app run.py create-admin
python run.py
```

Open <http://127.0.0.1:5000/>. The initial admin must change the temporary password after login. `python run.py` binds to loopback and uses Flask's development server; use it only for local development.

## Architecture and roles

The Flask application factory in `app/__init__.py` initializes CSRF, database access, routes, security headers, and safe error pages. Jinja templates are in `app/templates`; vanilla JavaScript and CSS are in `app/static`. Services apply business rules, repositories use parameterized SQLite statements, and `app/schema.sql` defines the four approved tables: `users`, `categories`, `documents`, and `audit_logs`. SQLite connections enable foreign keys. No Phase 7 schema change was made.

| Role | Permissions |
| --- | --- |
| System Administrator | Manage user accounts and passwords, manage unused categories, and read audit logs. No document access. |
| Creator-Admin | Search and retrieve their owned documents; upload, edit, replace, and delete only their own documents; use My Uploads. |
| Standard User | Search, view metadata, preview PDFs, and download. No document mutations or administration. |

Sign in at `/login`. Use **Documents** to search/filter and open metadata; PDF preview uses the protected inline route, while DOCX/PPTX are download-only. Creator-Admins use **My Uploads** for owner actions. System Administrators use the administration navigation for accounts, categories, and audit logs. Backend role and ownership checks enforce access independently of menu visibility.

The default SQLite database is under `instance/`; private uploads default to `instance/uploads`. The upload location is validated to resolve outside Flask's public static directory. Production operators must also restrict Windows NTFS ACLs for the database, upload directory, secret environment, and backups to the SEDMS service account and authorized backup operators; the application does not set host ACLs. Keep private storage outside any web-server static/document root.

## Phase 2 document behavior

- Creator-Admins can upload, edit metadata, replace, and delete only documents they own. The owner ID always comes from the authenticated account, never submitted form/API data.
- Standard Users can search, view metadata, preview PDFs, and download files. Backend role checks enforce read-only behavior.
- System Administrators have no document-management privileges.
- Accepted extensions are PDF, DOCX, and PPTX. Content is validated against its format; malformed packages, macro-enabled files, embedded executables/files, encrypted PDFs, and active PDF actions are rejected.
- The exact document file limit is **7,000,000 bytes**. Files are counted while streaming; Flask's request limit includes multipart overhead.
- Files use generated opaque names in private storage outside the static directory. DOCX/PPTX are download-only. PDFs can be previewed inline through authenticated routes.
- Authorized download responses are logged as `DOCUMENT_DOWNLOAD_REQUESTED` with `SUCCESS` after the response is prepared. This records the application-side request/response preparation; it does not claim the client received the complete file. Uploads, replacements, metadata changes, deletions, rejected uploads, and blocked owner access are also audited. Audit data is retained indefinitely.
- Deactivating a Creator-Admin retains their documents and ownership records. Category deletion is prevented while documents reference a category.

## Phase 4 search and retrieval

The authenticated `/documents` page and `GET /api/documents` share the same server-side search rules. Search matches title, author, keywords, and description. Optional `category`, `date_from`, and `date_to` filters can be combined; dates use `YYYY-MM-DD` and include both boundary dates. `sort` accepts only `newest` or `oldest`. `page` must be a positive whole number and `per_page` accepts 1–100 (the page UI offers 10, 20, 50, and 100). Invalid values and reversed date ranges are rejected with HTTP 400. Search terms are bound as SQL parameters and `%`, `_`, and the escape character are treated literally.

Page links retain all active filters and sort settings. Document details expose user-facing metadata and the original filename, never a private storage path or generated storage identifier. PDF preview and all downloads use authenticated protected routes; DOCX and PPTX downloads remain attachments and their details page explains that preview is unavailable. Standard Users have backend-enforced read-only access to repository documents, Creator-Admins see only their own documents for management and retrieval, and System Administrators cannot access documents. The search page is server-rendered and progressively enhanced with a vanilla JavaScript loading indicator; validation errors and no-match results are presented accessibly.

Search query parameters:

| Parameter | Meaning |
| --- | --- |
| `q` | Search title, author, keywords, and description (up to 200 characters) |
| `category` | Existing category ID |
| `date_from`, `date_to` | Inclusive upload-date range (`YYYY-MM-DD`) |
| `sort` | `newest` (default) or `oldest` |
| `page` | Positive one-based page number (default 1) |
| `per_page` | Results per page (default 20; maximum 100) |

## Phase 5 owner operations

Creator-Administrators have a dedicated **My Uploads** page at `/my-uploads`. The page lists only records whose owner is the authenticated account and provides links/forms for metadata editing, file replacement, and two-step deletion confirmation. These operations reuse the existing document service, validation pipeline, private-storage helpers, CSRF protection, and owner checks. Owner IDs are always resolved from the authenticated user/database; request-supplied IDs are ignored. Standard Users remain read-only, and System Administrators remain denied document access.

Owner-operation outcomes are audited with the authenticated actor and `document:<id>` target. Successful metadata edits, replacements, and deletions use `DOCUMENT_METADATA_UPDATED`, `DOCUMENT_REPLACED`, and `DOCUMENT_DELETED`. Invalid metadata and replacement files use `DOCUMENT_METADATA_UPDATE_REJECTED` and `DOCUMENT_REPLACEMENT_REJECTED` with `FAILED` status. Unauthorized role/ownership operations use `DOCUMENT_ACCESS_DENIED` with `BLOCKED` status. Replacement keeps the existing file until the database change commits and removes the obsolete file afterward; deletion moves the file to private trash during the database transaction and restores it if the database operation fails.

## Phase 6 UI polish

The shared Jinja shell provides role-appropriate navigation with current-page indicators, an accessible skip link, and a small-screen navigation toggle that supports keyboard dismissal. The responsive navy/green visual system applies across search results, document details and preview, My Uploads owner actions, administration forms and tables, audit filters, and feedback states. Horizontally wide data tables remain usable in labelled, keyboard-focusable scroll regions on narrow screens. Visible focus styles, semantic landmarks, live status feedback, and reduced-motion preferences support accessible use. This phase changes presentation assets and templates only; it does not change the database schema or backend permissions.

## Phase 7 hardening

Production application-factory settings force debug/testing/template-reload off and session cookies secure, and production startup requires a valid process-environment `SECRET_KEY` (not a value loaded only from `.env`). Unexpected HTML errors use a generic page; unexpected `/api/` errors use a generic JSON response. Responses retain restrictive security headers and no-store caching. Runtime, development, and optional Windows WSGI-server dependencies are version-pinned. Automated verification uses isolated databases and upload paths; no live data is used as a test fixture.

## Phase 3 system administration

System Administrators can manage document categories from **Administration → Category Management**. Names are trimmed, required, limited to 100 characters, and checked for Unicode case-insensitive duplicates. Categories in use cannot be deleted; documents are never deleted or reassigned by category administration. Successful create, rename, and delete operations are audited.

The read-only **Audit Logs** page supports action, status, actor, and inclusive UTC date-range filters with pagination. Event details expose only existing audit fields; password hashes and temporary credentials are not included. Audit records are append-only in application routes and have no edit or delete endpoints. Viewing or filtering logs does not create audit events; denied category/audit administration access is recorded as `ADMIN_ACCESS_DENIED` with `BLOCKED` status.

Category JSON endpoints (writes require a valid CSRF token):

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/admin/categories` | List categories |
| `POST` | `/api/admin/categories` | Create a category with `{ "name": "..." }` |
| `PATCH` | `/api/admin/categories/<id>` | Rename a category |
| `DELETE` | `/api/admin/categories/<id>` | Delete an unused category |

Audit endpoints are read-only and System Administrator only:

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/admin/audit-logs` | Filtered and paginated audit records |
| `GET` | `/api/admin/audit-logs/<id>` | One audit record |

The audit list accepts `action`, `status`, `user`, `date_from`, `date_to`, `page`, and `page_size`. Page size defaults to 25 and is capped at 100.

## CSRF protection

Flask-WTF `CSRFProtect` is initialized centrally and remains enabled for HTML and JSON mutations. Every HTML POST form must contain `<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">`. Same-origin JSON clients must read the `csrf-token` meta element in `base.html` and send it in the `X-CSRFToken` header for POST, PUT, PATCH, and DELETE. Do not disable global CSRF protection or exempt document mutation routes.

## Tests and checks

Install `requirements-dev.txt`, then run:

```powershell
python -m pytest -v
python -m compileall -q app tests config.py run.py
python -m pip check
node --check app/static/js/navigation.js
node --check app/static/js/document_search.js
node --check app/static/js/owner_operations.js
node --check app/static/js/admin_categories.js
```

The test fixtures create isolated temporary SQLite databases and private upload directories; they do not use, reset, or delete `instance/sedms.sqlite3`. Tests cover the foundation, authentication and role protections, upload limits/content validation, ownership isolation, private storage, search, PDF preview/download, category administration, audit filtering/pagination/authorization, and HTML/JSON CSRF enforcement.

## Configuration, database, and backups

Configuration is loaded from environment variables (a local `.env` is supported for development). Relevant settings include `SECRET_KEY`, `SEDMS_ENV`, `SEDMS_INSTANCE_PATH`, `SEDMS_DATABASE`, `SEDMS_UPLOAD_FOLDER`, `SEDMS_TRUSTED_PROXIES`, and `SESSION_COOKIE_SECURE`. Forwarded client IPs are accepted only when the immediate peer is configured as a trusted proxy; configure only the actual reverse-proxy IP/CIDR and never trust arbitrary forwarded headers. Production mode forces `DEBUG=False`, disables template auto-reload, requires a process-environment secret, enables Secure session cookies, and adds HSTS. HTTPS must be provided at the edge or by a TLS-terminating reverse proxy.

SQLite defaults to `instance/sedms.sqlite3`. Connections enable foreign keys. The four tables are `users`, `categories`, `documents`, and `audit_logs`; document owner/category references are restricted from deletion. Private documents are stored under the configured upload path, outside publicly served static assets.

### Production deployment (Windows)

Install the runtime and separately pinned Waitress WSGI server. Waitress supports Windows and can call an application factory ([official runner documentation](https://docs.pylonsproject.org/projects/waitress/en/latest/runner.html)). Terminate HTTPS at a maintained reverse proxy or load balancer; bind Waitress to loopback so its listener is not directly exposed. Example PowerShell session (replace paths and proxy address with deployment values):

```powershell
python -m pip install -r requirements-prod.txt
$env:SEDMS_ENV = 'production'
$env:SECRET_KEY = (python -c "import secrets; print(secrets.token_urlsafe(48))")
$env:SESSION_COOKIE_SECURE = 'true'
$env:SEDMS_INSTANCE_PATH = 'D:\SEDMS\instance'
$env:SEDMS_DATABASE = 'D:\SEDMS\instance\sedms.sqlite3'
$env:SEDMS_UPLOAD_FOLDER = 'E:\SEDMS-private\uploads'
$env:SEDMS_TRUSTED_PROXIES = '127.0.0.1'
flask --app run.py init-db
flask --app run.py create-admin
waitress-serve --listen=127.0.0.1:8080 --call app:create_app
```

For a persistent service, provision the secret in the service manager or secret store; do not rely on a temporary PowerShell session. Configure the proxy to overwrite/sanitize forwarding headers, set `SEDMS_TRUSTED_PROXIES` to only its actual source IP/CIDR, and do not use `--debug`. Restrict the database, private uploads, backups, and service environment ACLs to authorized operators. Do not expose SQLite or uploaded files through a static alias. A public deployment was not performed or penetration-tested.

### Render Free demonstration deployment

Render Free has an ephemeral filesystem and no persistent disk. SQLite and uploaded files stored by this service can be lost on a restart, redeploy, or idle spin-down. Use this setup only for a temporary demonstration with replaceable data. Render Free also does not provide a service Shell, so initialize and bootstrap through the startup entrypoint below; do not put an interactive `create-admin` prompt in the Render start command.

In Render, create a **Free Web Service**. Set:

| Setting | Value |
| --- | --- |
| Build Command | `pip install -r requirements-prod.txt` |
| Start Command | `python render_start.py` |

Set these environment variables in the Render dashboard:

| Variable | Value |
| --- | --- |
| `SEDMS_ENV` | `production` |
| `SECRET_KEY` | A unique `secrets.token_urlsafe(48)` value stored as a Render secret. Never commit or print it. |
| `SEDMS_INSTANCE_PATH` | `/tmp/sedms` |
| `SEDMS_DATABASE` | `/tmp/sedms/sedms.sqlite3` |
| `SEDMS_UPLOAD_FOLDER` | `/tmp/sedms/uploads` |
| `SESSION_COOKIE_SECURE` | `true` |
| `SEDMS_BOOTSTRAP_ADMIN_NAME` | Initial administrator's name, set as a protected environment value. |
| `SEDMS_BOOTSTRAP_ADMIN_EMAIL` | Initial administrator's email. |
| `SEDMS_BOOTSTRAP_ADMIN_PASSWORD` | A unique temporary password of 10–128 characters, set as a protected environment value. |
| `PORT` | Do not set manually; Render provides it and `render_start.py` reads it. |
| `SEDMS_TRUSTED_PROXIES` | Leave unset unless the exact trusted proxy source IP/CIDR is known. Never use a catch-all network. |

`render_start.py` binds Waitress to `0.0.0.0` and the Render-provided port. It defaults SQLite and uploads to `/tmp/sedms`, outside Flask's public static directory. On startup, it runs database initialization and category seeding only when the configured SQLite file is absent. If a file exists but is corrupt or has an incomplete schema, startup fails closed rather than replacing it. A missing database produces an explicit startup log message because it can indicate that Render's ephemeral data was lost.

The first administrator is provisioned non-interactively only when the database contains no System Administrator. Provisioning uses the existing atomic initial-admin creation path, creates the account with `must_change_password` enabled, and does not print the name, email, or password. The bootstrap values are removed from the running process environment after the check. Existing databases with an administrator cannot use those values to create a second administrator. The guard is stored in the SQLite database: after a complete ephemeral filesystem loss, the next empty database is a fresh demo instance and can be bootstrapped again if the Render environment values remain configured. Remove them from the Render service settings when no longer needed; if a later data loss occurs after removal, deliberately add new bootstrap values to restore access.

**Data and backup limits:** Render Free services can spin down after 15 minutes without inbound traffic, and Render documents that files written to the service filesystem are lost on spin-down, restart, or redeploy. This project has no remote full-database-and-uploads export endpoint, and Render Free does not provide Shell access for copying those files. Therefore there is no reliable complete backup procedure for live Render Free data. Keep original demonstration documents and any reproducible metadata locally, and do not enter records that must be preserved. The Windows backup procedure below applies to a machine where the SQLite file and uploads directory are directly accessible; it is not a Render Free backup method.

### Manual backup and restore (PowerShell)

**The SQLite database and private uploads must be backed up as one coordinated recovery point.** A database row references a private stored file, so copying either side while uploads, replacements, or deletions are occurring can produce a mismatched backup. Do not back up the database and uploads independently while document operations are active.

#### Coordinated backup

1. Choose a protected backup volume outside the project and private upload directory. The timestamped database and upload folder names must match.
2. Stop SEDMS before copying either item. If it is running in a PowerShell console, press **Ctrl+C** there and wait for the process to exit. If it runs as a Windows service, stop that named service from an elevated PowerShell window (for example, `Stop-Service -Name 'SEDMS'`) and confirm it is stopped with `Get-Service -Name 'SEDMS'`. Keep it stopped through the database backup, uploads copy, and verification so no document operation can change either side.
3. Run the following from the project directory. Set `$backupRoot` to a protected location with enough free space. The script stops on a timestamp collision instead of overwriting a previous backup. It uses the configured database/upload paths when set, otherwise the local defaults.

```powershell
$backupRoot = 'D:\SEDMS-Backups'
New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null
$stamp = Get-Date -Format yyyyMMdd-HHmmss-fff
$databasePath = $env:SEDMS_DATABASE
if (-not $databasePath) { $databasePath = 'instance\sedms.sqlite3' }
$privateUploadsPath = $env:SEDMS_UPLOAD_FOLDER
if (-not $privateUploadsPath) { $privateUploadsPath = 'instance\uploads' }
$databaseBackupPath = Join-Path $backupRoot "sedms-$stamp.sqlite3"
$uploadsBackupPath = Join-Path $backupRoot "uploads-$stamp"
if (Test-Path -LiteralPath $databaseBackupPath) { throw 'Database backup already exists; choose another timestamp.' }
if (Test-Path -LiteralPath $uploadsBackupPath) { throw 'Uploads backup already exists; choose another timestamp.' }
if (-not (Test-Path -LiteralPath $databasePath -PathType Leaf)) { throw "Database not found: $databasePath" }
if (-not (Test-Path -LiteralPath $privateUploadsPath -PathType Container)) { throw "Private uploads folder not found: $privateUploadsPath" }

python -c "import sqlite3,sys; source=sqlite3.connect(sys.argv[1]); target=sqlite3.connect(sys.argv[2]); source.backup(target); target.close(); source.close()" $databasePath $databaseBackupPath
if ($LASTEXITCODE -ne 0) { throw 'SQLite backup command failed.' }
robocopy $privateUploadsPath $uploadsBackupPath /E /COPY:DAT /R:2 /W:2
if ($LASTEXITCODE -gt 7) { throw "Uploads copy failed with robocopy exit code $LASTEXITCODE. Keep SEDMS stopped and investigate." }
python -c "import sqlite3,sys; from pathlib import Path; p=Path(sys.argv[1]).resolve(); c=sqlite3.connect(p.as_uri()+'?mode=ro',uri=True); integrity=c.execute('PRAGMA integrity_check').fetchone()[0]; fk=c.execute('PRAGMA foreign_key_check').fetchall(); print('integrity_check:',integrity); print('foreign_key_check violations:',len(fk)); c.close(); sys.exit(0 if integrity=='ok' and not fk else 1)" $databaseBackupPath
if ($LASTEXITCODE -ne 0) { throw 'Backup verification failed. Do not use this database/uploads pair as a recovery point.' }
```

4. Confirm both timestamped items exist: `sedms-<stamp>.sqlite3` and `uploads-<same-stamp>`. Keep them together, encrypt backups at rest, and restrict their ACLs to authorized backup operators.
5. After both copies and database checks succeed, restart SEDMS using the same method used to stop it. For a console run, start the usual local or production command again; for a Windows service, use `Start-Service -Name 'SEDMS'` and confirm `Get-Service -Name 'SEDMS'` reports `Running`. Smoke-test sign-in and an authorized document listing. If the backup or verification failed, do not label the pair usable; resolve the failure before restarting or taking a replacement pair.

Do not copy the database file while document operations are occurring. Do not take the database snapshot at one time and the uploads snapshot later while SEDMS is running.

#### Restoration

Restoration replaces the active database contents and should only be done after explicit operator intent. Stop SEDMS and keep it stopped until the restored database and its matching private files have been checked. Match the database and uploads backups by their timestamp suffix. The following PowerShell variables must be set to the correct paths before running the commands:

```powershell
$databasePath = 'D:\SEDMS\instance\sedms.sqlite3'
$selectedDatabaseBackupPath = 'D:\SEDMS-Backups\sedms-20261115-120000-000.sqlite3'
$privateUploadsPath = 'E:\SEDMS-private\uploads'
$selectedUploadsBackupPath = 'D:\SEDMS-Backups\uploads-20261115-120000-000'
$stamp = Get-Date -Format yyyyMMdd-HHmmss-fff
$recoveryCopyDestination = "$databasePath.before-restore-$stamp.sqlite3"
$uploadsRecoveryCopyDestination = "$privateUploadsPath.before-restore-$stamp"

if (-not (Test-Path -LiteralPath $databasePath -PathType Leaf)) { throw "Active database not found: $databasePath" }
if (-not (Test-Path -LiteralPath $selectedDatabaseBackupPath -PathType Leaf)) { throw "Selected database backup not found: $selectedDatabaseBackupPath" }
if (-not (Test-Path -LiteralPath $privateUploadsPath -PathType Container)) { throw "Active private uploads folder not found: $privateUploadsPath" }
if (-not (Test-Path -LiteralPath $selectedUploadsBackupPath -PathType Container)) { throw "Selected uploads backup not found: $selectedUploadsBackupPath" }
if (Test-Path -LiteralPath $recoveryCopyDestination) { throw 'Database recovery-copy destination already exists.' }
if (Test-Path -LiteralPath $uploadsRecoveryCopyDestination) { throw 'Uploads recovery-copy destination already exists.' }

# Verify the selected database backup before preserving or replacing anything.
python -c "import sqlite3,sys; from pathlib import Path; p=Path(sys.argv[1]).resolve(); c=sqlite3.connect(p.as_uri()+'?mode=ro',uri=True); integrity=c.execute('PRAGMA integrity_check').fetchone()[0]; fk=c.execute('PRAGMA foreign_key_check').fetchall(); print('integrity_check:',integrity); print('foreign_key_check violations:',len(fk)); c.close(); sys.exit(0 if integrity=='ok' and not fk else 1)" $selectedDatabaseBackupPath
if ($LASTEXITCODE -ne 0) { throw 'Selected database backup failed validation; nothing was restored.' }

# Preserve both currently active items first. Never reuse these destinations.
Copy-Item -LiteralPath $databasePath -Destination $recoveryCopyDestination
robocopy $privateUploadsPath $uploadsRecoveryCopyDestination /E /COPY:DAT /R:2 /W:2
if ($LASTEXITCODE -gt 7) { throw "Could not preserve current uploads (robocopy exit code $LASTEXITCODE); do not continue." }

# Restore the selected database while SEDMS is stopped.
python -c "import sqlite3,sys; source=sqlite3.connect(sys.argv[1]); target=sqlite3.connect(sys.argv[2]); source.backup(target); target.close(); source.close()" $selectedDatabaseBackupPath $databasePath
if ($LASTEXITCODE -ne 0) { throw 'Database restore failed. Keep SEDMS stopped and recover from the preserved database copy.' }
python -c "import sqlite3,sys; from pathlib import Path; p=Path(sys.argv[1]).resolve(); c=sqlite3.connect(p.as_uri()+'?mode=ro',uri=True); integrity=c.execute('PRAGMA integrity_check').fetchone()[0]; fk=c.execute('PRAGMA foreign_key_check').fetchall(); print('integrity_check:',integrity); print('foreign_key_check violations:',len(fk)); c.close(); sys.exit(0 if integrity=='ok' and not fk else 1)" $databasePath
if ($LASTEXITCODE -ne 0) { throw 'Restored database failed validation. Keep SEDMS stopped and investigate.' }

# Copy the matching private files without purging/deleting existing files.
robocopy $selectedUploadsBackupPath $privateUploadsPath /E /COPY:DAT /R:2 /W:2
if ($LASTEXITCODE -gt 7) { throw "Uploads restoration failed (robocopy exit code $LASTEXITCODE). Keep SEDMS stopped and investigate." }
python -c "import sqlite3,sys; from pathlib import Path; db=Path(sys.argv[1]); root=Path(sys.argv[2]); c=sqlite3.connect(db.as_uri()+'?mode=ro',uri=True); names=[r[0] for r in c.execute('SELECT storage_filename FROM documents')]; c.close(); missing=[n for n in names if not (root/n).is_file()]; print('document file references:',len(names)); print('missing private files:',len(missing)); sys.exit(1 if missing else 0)" $databasePath $privateUploadsPath
if ($LASTEXITCODE -ne 0) { throw 'One or more database-referenced files are missing. Keep SEDMS stopped and restore/repair the matching uploads snapshot.' }
```

If any validation or copy fails, keep SEDMS stopped. The active database recovery copy and uploads recovery copy are named in `$recoveryCopyDestination` and `$uploadsRecoveryCopyDestination`; preserve them until the restore has been reviewed. After verifying database integrity and zero missing referenced files, restart the application using its normal service/console method and smoke-test sign-in, search, and authorized document retrieval. Do not restore an untrusted backup. No restoration is executed by these instructions. Audit records are retained indefinitely; automatic deletion and ownership transfer are not implemented.

### Known limitations and readiness

- This academic project is not security-certified or penetration-tested.
- No public deployment, TLS certificate, reverse-proxy setup, production ACL configuration, or disaster-recovery drill was performed.
- Operators must set host-level permissions; the application only verifies that the private upload path resolves outside Flask's static directory.
- SQLite and local file storage target a single-host academic deployment. High availability, shared storage, background malware scanning, and automated backup scheduling are outside scope.
- File signature/package validation does not certify a file harmless; antivirus or content-disarm integration is not present.
- Password reset email is not provided. Administrators issue temporary credentials out of band; users must change them at next login.

Phase 7 readiness: **suitable for a controlled staging setup after an operator configures and verifies secrets, HTTPS/proxy trust, Windows ACLs, and protected backups; not verified for public production launch.**

## Current project structure

```text
app/
  __init__.py, auth.py, admin.py, documents.py, cli.py, db.py, schema.sql
  api/documents.py
  repositories/audit.py, categories.py, documents.py, users.py
  security/decorators.py, document_validation.py, proxy.py
  services/auth_service.py, audit_service.py, category_service.py, document_service.py, user_service.py
  static/css/site.css
  templates/documents/ (list, My Uploads, upload, detail, delete confirmation)
  static/js/ (navigation.js, document_search.js, owner_operations.js, admin_categories.js)
  templates/errors/
  templates/admin/ (dashboard, users, categories, audit logs, credentials)
  templates/ (base, login, password change, user home)
config.py, run.py, requirements.txt, requirements-dev.txt, requirements-prod.txt, .env.example
instance/ (database and private files; keep private)
tests/
```
