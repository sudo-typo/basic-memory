# Security Audit Report

**Date:** 2026-02-15
**Scope:** Full codebase review of `basic-memory`
**Auditor:** Automated security analysis

---

## Summary

This document describes security issues found during a review of the Basic Memory codebase.
Issues are organized by severity (Critical, High, Medium, Low) and include file locations,
code excerpts, and recommended fixes.

| # | Issue | Severity | Category |
|---|-------|----------|----------|
| 1 | SQL injection via entity type filter (Postgres) | Critical | Injection |
| 2 | SQL injection via entity type filter (SQLite) | Critical | Injection |
| 3 | SQL injection via search item type filter | Medium | Injection |
| 4 | SQL injection via Postgres JSON path interpolation | Medium | Injection |
| 5 | Database credentials logged in plaintext | High | Information Disclosure |
| 6 | Exception details exposed in API responses | High | Information Disclosure |
| 7 | Internal file paths exposed in error responses | Medium | Information Disclosure |
| 8 | Remote shell script execution without verification | Medium | Code Execution |
| 9 | No rate limiting on API endpoints | Medium | Denial of Service |
| 10 | Config file written without restrictive permissions | Low | Access Control |
| 11 | API key and tokens stored in plaintext on disk | Low | Secrets Management |

---

## Critical

### 1. SQL Injection via Entity Type Filter (Postgres)

**File:** `src/basic_memory/repository/postgres_search_repository.py:662-671`

**Description:** The `types` parameter from `SearchQuery` is an `Optional[List[str]]` with no
input validation. User-supplied strings are directly interpolated into a raw SQL JSONB
containment expression via f-string formatting.

**Code:**

```python
if types:
    type_conditions = []
    for entity_type in types:
        type_conditions.append(
            f'search_index.metadata @> \'{{"entity_type": "{entity_type}"}}\''
        )
    conditions.append(f"({' OR '.join(type_conditions)})")
```

**Attack Vector:** A caller can supply a `types` value containing JSON/SQL metacharacters to
break out of the quoted context and inject arbitrary SQL:

```
types=["x\"}}' OR 1=1 --"]
```

This would produce:

```sql
search_index.metadata @> '{"entity_type": "x"}}' OR 1=1 --"}'
```

**Input Path:** MCP tool `search_notes` -> API router `search_router.py` -> `SearchService` ->
`PostgresSearchRepository.full_text_search()`. The `types` field in `SearchQuery` (Pydantic) is
`Optional[List[str]]` with no sanitization.

**Fix:** Use parameterized queries instead of string interpolation. Replace the f-string JSONB
expression with SQLAlchemy `text()` binds:

```python
if types:
    type_conditions = []
    for idx, entity_type in enumerate(types):
        param_name = f"entity_type_{idx}"
        params[param_name] = json.dumps({"entity_type": entity_type})
        type_conditions.append(f"search_index.metadata @> :{param_name}::jsonb")
    conditions.append(f"({' OR '.join(type_conditions)})")
```

---

### 2. SQL Injection via Entity Type Filter (SQLite)

**File:** `src/basic_memory/repository/sqlite_search_repository.py:644-649`

**Description:** Same issue as #1 but for the SQLite backend. User-supplied `types` strings
are directly interpolated into a `json_extract()` call via f-string.

**Code:**

```python
if types:
    type_list = ", ".join(f"'{t}'" for t in types)
    conditions.append(
        f"json_extract(search_index.metadata, '$.entity_type') IN ({type_list})"
    )
```

**Attack Vector:** A `types` value containing a single quote breaks out of the SQL string
literal:

```
types=["x' OR '1'='1"]
```

Produces:

```sql
json_extract(search_index.metadata, '$.entity_type') IN ('x' OR '1'='1')
```

**Fix:** Use parameterized placeholders:

```python
if types:
    type_placeholders = []
    for idx, t in enumerate(types):
        param_name = f"type_{idx}"
        params[param_name] = t
        type_placeholders.append(f":{param_name}")
    conditions.append(
        f"json_extract(search_index.metadata, '$.entity_type') IN ({', '.join(type_placeholders)})"
    )
```

---

## High

### 5. Database Credentials Logged in Plaintext

**File:** `src/basic_memory/db.py:76, 83`

**Description:** When using the Postgres backend, the full `database_url` (which typically
contains credentials in the format `postgresql+asyncpg://user:password@host:port/db`) is
logged at INFO level.

**Code:**

```python
logger.info(f"Using Postgres database: {config.database_url}")
```

**Impact:** Credentials appear in log files, which may be accessible to other users on shared
systems, forwarded to log aggregation services, or included in bug reports.

**Fix:** Sanitize the URL before logging by stripping credentials:

```python
from urllib.parse import urlparse, urlunparse

def sanitize_db_url(url: str) -> str:
    parsed = urlparse(url)
    if parsed.password:
        sanitized = parsed._replace(netloc=f"{parsed.username}:***@{parsed.hostname}:{parsed.port}")
        return urlunparse(sanitized)
    return url

logger.info(f"Using Postgres database: {sanitize_db_url(config.database_url)}")
```

---

### 6. Exception Details Exposed in API Responses

**File:** `src/basic_memory/api/app.py:128-139`

**Description:** The global exception handler returns the full `str(exc)` as the HTTP 500
response detail. This can expose internal implementation details, file system paths, database
structure, and stack trace fragments to API clients.

**Code:**

```python
@app.exception_handler(Exception)
async def exception_handler(request, exc):
    logger.exception("API unhandled exception", ...)
    return await http_exception_handler(
        request, HTTPException(status_code=500, detail=str(exc))
    )
```

**Impact:** Information disclosure to external clients, aiding reconnaissance for further
attacks.

**Fix:** Return a generic error message to clients and keep full details in server logs only:

```python
@app.exception_handler(Exception)
async def exception_handler(request, exc):
    logger.exception("API unhandled exception", error=str(exc), ...)
    return await http_exception_handler(
        request, HTTPException(status_code=500, detail="Internal server error")
    )
```

---

## Medium

### 3. SQL Injection via Search Item Type Filter

**Files:**
- `src/basic_memory/repository/sqlite_search_repository.py:640-642`
- `src/basic_memory/repository/postgres_search_repository.py:658-660`

**Description:** The `search_item_types` parameter (a list of `SearchItemType` enum values)
has its `.value` attribute interpolated directly into SQL via f-strings. While the
`SearchItemType` enum constrains values to `"entity"`, `"observation"`, and `"relation"`, this
pattern violates defense-in-depth. If the enum is extended or the validation is bypassed, it
becomes exploitable.

**Code (both backends):**

```python
if search_item_types:
    type_list = ", ".join(f"'{t.value}'" for t in search_item_types)
    conditions.append(f"search_index.type IN ({type_list})")
```

**Fix:** Use parameterized queries for consistency and defense-in-depth:

```python
if search_item_types:
    type_placeholders = []
    for idx, t in enumerate(search_item_types):
        param_name = f"search_type_{idx}"
        params[param_name] = t.value
        type_placeholders.append(f":{param_name}")
    conditions.append(f"search_index.type IN ({', '.join(type_placeholders)})")
```

---

### 4. SQL Injection via Postgres JSON Path Interpolation

**File:** `src/basic_memory/repository/postgres_search_repository.py:686-689`

**Description:** The Postgres JSON path operator expressions (`#>>` and `#>`) use path strings
built from `metadata_filters` keys. While `_KEY_RE = r"^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$"`
provides regex validation on keys in `metadata_filters.py:11`, the resulting path is still
directly interpolated into the SQL string rather than parameterized.

**Code:**

```python
path = build_postgres_json_path(filt.path_parts)  # Returns e.g. "{status}" or "{schema,confidence}"
text_expr = f"({metadata_expr} #>> '{path}')"
json_expr = f"({metadata_expr} #> '{path}')"
```

**Risk:** The regex validation (`_KEY_RE`) limits keys to `[A-Za-z0-9_-]` characters, which
mitigates most injection vectors. However, directly interpolating values into SQL strings
remains poor practice. If the regex validation is changed or bypassed upstream, this becomes
exploitable.

**Fix:** Use parameterized path arrays with Postgres's native array indexing:

```python
path_param = f"json_path_{idx}"
params[path_param] = filt.path_parts
text_expr = f"({metadata_expr} #>> :{path_param})"
```

Or verify that the regex remains the sole input gate and add an additional assertion at the
SQL construction site.

---

### 7. Internal File Paths Exposed in Error Responses

**Files:**
- `src/basic_memory/api/v2/routers/resource_router.py:78-80`
- `src/basic_memory/api/v2/routers/importer_router.py:145, 180`
- `src/basic_memory/api/v2/routers/prompt_router.py` (template errors)

**Description:** Several API routes include internal file system paths or raw exception
messages in HTTP error response bodies.

**Code example:**

```python
raise HTTPException(
    status_code=404,
    detail=f"File not found: {entity.file_path}",
)
```

**Impact:** Reveals internal directory structure to API callers.

**Fix:** Return generic messages. Log details server-side:

```python
logger.warning("File not found", file_path=entity.file_path)
raise HTTPException(status_code=404, detail="Requested resource not found")
```

---

### 8. Remote Shell Script Execution Without Verification

**File:** `src/basic_memory/cli/commands/cloud/rclone_installer.py:72, 106`

**Description:** The rclone installer downloads and executes a remote shell script via
`curl | sudo bash` without any integrity verification (no checksum, no signature check).

**Code:**

```python
run_command(["sh", "-c", "curl https://rclone.org/install.sh | sudo bash"])
```

**Impact:** If the rclone.org domain is compromised, or a MITM attack intercepts the HTTPS
connection (e.g., via a compromised CA), arbitrary code runs as root on the user's machine.

**Fix:**
1. Download the script to a temporary file first
2. Verify its SHA256 checksum against a known-good value
3. Only then execute it
4. Alternatively, prefer package manager installation (already attempted as primary path)
   and remove the `curl | bash` fallback

---

### 9. No Rate Limiting on API Endpoints

**File:** `src/basic_memory/api/app.py` (all routers)

**Description:** No rate limiting middleware is configured on any FastAPI endpoint. All CRUD,
search, and import endpoints can be called at unlimited frequency.

**Impact:** In cloud deployments (where the API is network-accessible), this enables:
- Denial of service via resource exhaustion
- Brute-force enumeration of entities/projects
- Abuse of search/import endpoints for resource-intensive operations

**Fix:** Add rate limiting middleware such as `slowapi`:

```python
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address

limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

@router.post("/search")
@limiter.limit("30/minute")
async def search(...):
    ...
```

**Note:** For local-only deployments (ASGI transport), rate limiting is less critical since
the API is only accessible in-process. This is primarily a concern for cloud mode.

---

## Low

### 10. Config File Written Without Restrictive Permissions

**File:** `src/basic_memory/config.py:653-658`

**Description:** The `save_basic_memory_config()` function writes the configuration file
(which may contain `cloud_api_key`) using `Path.write_text()` without setting restrictive
file permissions. The resulting file inherits the default umask, which on many systems is
`0o644` (world-readable).

**Code:**

```python
def save_basic_memory_config(file_path: Path, config: BasicMemoryConfig) -> None:
    config_dict = config.model_dump(mode="json")
    file_path.write_text(json.dumps(config_dict, indent=2))
```

**Impact:** On shared systems, other users can read the config file and extract the
`cloud_api_key`.

**Note:** The token file (`~/.basic-memory/basic-memory-cloud.json`) correctly uses
`os.chmod(self.token_file, 0o600)` in `cli/auth.py:196`. The config file should follow the
same pattern.

**Fix:** Set restrictive permissions after writing:

```python
def save_basic_memory_config(file_path: Path, config: BasicMemoryConfig) -> None:
    config_dict = config.model_dump(mode="json")
    file_path.write_text(json.dumps(config_dict, indent=2))
    os.chmod(file_path, 0o600)
```

---

### 11. API Key and Tokens Stored in Plaintext on Disk

**Files:**
- `src/basic_memory/config.py` — `cloud_api_key` stored in `~/.basic-memory/config.json`
- `src/basic_memory/cli/auth.py` — OAuth tokens stored in `~/.basic-memory/basic-memory-cloud.json`

**Description:** Both the API key and OAuth access/refresh tokens are stored as plaintext
JSON files on disk. While the token file has correct permissions (0o600), neither file uses
encryption at rest.

**Impact:** If the user's home directory is compromised (e.g., backup exposure, shared
filesystem, malware), credentials are immediately usable.

**Fix (long-term):** Consider using the OS keychain for credential storage:
- macOS: `keychain` via `keyring` library
- Linux: `libsecret` / GNOME Keyring via `keyring` library
- Windows: Windows Credential Manager via `keyring` library

```python
import keyring

keyring.set_password("basic-memory", "cloud_api_key", api_key)
api_key = keyring.get_password("basic-memory", "cloud_api_key")
```

This is a lower-priority enhancement since file permissions provide adequate protection for
most single-user workstations.

---

## Local Deployment Applicability

The following analysis identifies which issues apply to **local deployment**, where the FastAPI
API is accessed exclusively via in-process `httpx.ASGITransport` (no network socket), the MCP
server uses `stdio` transport by default, and SQLite is the database backend.

### Applicable to Local Deployment

| Priority | # | Issue | Rationale |
|----------|---|-------|-----------|
| **Fix now** | 2 | SQLite SQL injection (`types`) | SQLite is the local database; `types` parameter is interpolated into SQL via f-string. Exploitable via prompt injection or compromised MCP client. |
| **Fix now** | 8 | `curl \| sudo bash` (rclone) | Executes entirely on the local machine as root with no integrity verification. Compromised source or MITM delivers arbitrary code. |
| **Fix soon** | 3 | SQLite SQL injection (`search_item_types`) | Enum constrains values today, but the f-string interpolation pattern is fragile. Parameterize for defense-in-depth. |
| **Fix soon** | 10 | Config file permissions | Config file (may contain `cloud_api_key`) written with default umask (`0o644`). Other users on shared systems can read it. |
| **Long-term** | 11 | Plaintext credentials on disk | Only relevant if cloud mode was ever configured. OS keychain would be a stronger alternative. |

### Not Applicable to Local Deployment

| # | Issue | Reason |
|---|-------|--------|
| 1 | Postgres SQL injection (`types`) | Local mode uses SQLite, not Postgres |
| 4 | Postgres JSON path interpolation | Postgres-only code path |
| 5 | DB credentials logged in plaintext | Postgres-only; SQLite has no credentials |
| 6 | Exception details in API responses | API is in-process only (ASGI transport); no external client can observe responses |
| 7 | File paths in error responses | Same as #6; user already knows their own file paths |
| 9 | No rate limiting | API is only accessible in-process; no external network exposure |

---

## Items Reviewed and Found Secure

The following areas were reviewed and found to have adequate security controls:

| Area | Finding |
|------|---------|
| **Path traversal** | Properly mitigated via `validate_project_path()` in `utils.py` using `.resolve()` and `.is_relative_to()` |
| **Deserialization** | Only `json.loads()` and `yaml.safe_load()` (via `python-frontmatter`) are used. No `pickle`, `marshal`, or unsafe YAML loading |
| **Command injection (formatter)** | Uses `shlex.split()` and `asyncio.create_subprocess_exec()` (no `shell=True`) |
| **PKCE OAuth flow** | Correctly implements SHA256 code challenge with `secrets.token_bytes(32)` |
| **File writes** | Atomic write pattern via `.tmp` suffix and `replace()` |
| **Bearer token handling** | Set at HTTP client creation, not per-request. Not leaked to redirects |
| **CORS** | No explicit CORS middleware means same-origin-only (secure default for local use) |
| **`.env` loading** | No `python-dotenv` or `load_dotenv()` usage. `.env` is gitignored |
| **eval/exec** | Not used anywhere with user-controlled input |
| **Multi-tenancy** | All repository queries filter by `project_id` |
