# ASSAY — Autonomous Controls-Testing, Evidence Verification & Audit Governance

[![ASSAY CI](https://github.com/navyarangwani/ASSAY/actions/workflows/ci.yml/badge.svg)](https://github.com/navyarangwani/ASSAY/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776AB)](pyproject.toml)
[![Verification](https://img.shields.io/badge/tests-67%2F67%20passing-brightgreen)](#verification--measured-results)

**ASSAY** is an experimental, open, and reproducible **policy-to-test compilation and verification platform** for procure-to-pay (P2P) internal controls. Instead of asking an LLM to emit unvalidated SQL or act as an opaque auditor, ASSAY compiles natural-language control policies into a typed Intermediate Representation (`ControlIR`), validates semantics across deterministic gates (`C1`–`C7`), executes AST-guarded read-only SQL over full transaction populations, challenges findings via an orthogonal two-stage blind adversarial verifier, seals evidence in an externally anchored SHA-256 Merkle/chain ledger with Ed25519 signatures, and gates final sign-off through human-in-the-loop (`H1`–`H8`) checkpoints.

> **Core Engineering Principle:** AI proposes; deterministic software validates; independent verification challenges; humans remain accountable.

---

## Why ASSAY (Architecture Thesis)

| Design Choice | Rejected Alternative | Why ASSAY Takes This Approach |
| :--- | :--- | :--- |
| **Typed `ControlIR`** | Direct LLM Policy-to-SQL | Makes policy semantics inspectable, type-checked, and testable against schema/micro-fixtures before any snapshot query runs ([ADR-001](docs/architecture/ADR-001-control-ir.md)). |
| **3-Store Isolation** | Shared R/W database | Separates the controlled-write Application DB, an enforced `SELECT`-only Transaction DB (`assay_ro`), and an isolated Evaluation Label Store never exposed to agents. |
| **SQLGlot AST Guard** | Keyword regex filters | Parses SQL into an AST and allows strictly one `SELECT` with read-only CTEs over per-snapshot allowlisted physical tables and safe functions—backed by PostgreSQL `default_transaction_read_only = on`. |
| **Orthogonal Blind Verifier** | Shared-compiler self-review | Agent 5 NEVER imports or calls `sql_compiler.py`; it reconstructs queries via LLM blind mode or orthogonal `verifier_rules.py`, compares full entity sets + provenance IDs, or emits `NOT_VERIFIED`. |
| **Externally Anchored Evidence** | Self-signed local hashes | Canonicalizes records (`v2.0`, fixed-scale `Decimal`, strict timezone-aware UTC, sorted provenance PKs), maintains an `O(log N)` Merkle frontier, and publishes Ed25519-signed out-of-band `CheckpointAnchor`s verified by public key only. |
| **Scoped Expiring Memory** | Free-text prompt memory | Approved `ReviewerLesson` rules only apply (`FAIL` -> `EXEMPT`, preserving `original_classification`) when non-empty `pattern` keys match, date-bounded `approved_exceptions` + active `employee_authorizations` hold, and `policy_version` matches. |
| **Abstention Preservation** | Silent `PASS`/`FAIL` guesses | Incomplete or partial evidence exports yield `UNKNOWN` (never `PASS`), and `ASSAYBench` flags duplicates, rejects invalid enums, and penalizes excess out-of-population `FAIL` predictions. |

---

## System Architecture

```mermaid
flowchart LR
    UI["React UI / API Client (Bearer Auth)"] --> API["FastAPI Gateway (/api/v1)"]
    API -->|Enqueue RunJob + Input Fingerprint| APP[("Application DB (34 Tables, PostgreSQL)")]
    WRK["Outbox Worker (SKIP LOCKED Lease + Heartbeat)"] -->|Claim & Resume| APP
    WRK --> LG["LangGraph Orchestrator (SqlAlchemyCheckpointSaver)"]

    subgraph Pipeline["Execution, Verification & Governance Gates"]
        ING["Bounded Policy Ingestion (PyMuPDF + SHA-256 Artifacts)"] --> A1["Agent 1: Policy Interpreter (DI Provider)"]
        A1 --> IR["Typed ControlIR + Strict C1-C7"]
        IR --> A2["Agent 2: Ambiguity Detector (Typed H1 Schemas)"]
        A2 -->|Ambiguous| H1["CheckpointGate H1"]
        A2 -->|Clear| A3["Agent 3: Schema Mapper + Pre-Flight DQ"]
        A3 --> A4["Agent 4: Test Designer + Fixture Check"]
        A4 --> COMP["Deterministic SQL Compiler / Bounded Repair"]
        COMP --> AST["SQLGlot AST Guard + Full-Pop Reconciliation"]
        AST --> A5["Agent 5: Orthogonal Blind Verifier (verifier_rules / LLM)"]
        A5 --> EV["Canonical v2 Evidence + O(log N) Merkle + External Anchor"]
        EV --> MEM["Date-Bounded Authorizer & Lesson Memory"]
        MEM --> GATES["H5/H6 Optimistic-Locked Reviews -> H8 Manager Workpaper Sign-off"]
    end

    LG --> Pipeline
    AST --> GW["ToolGateway (ToolCall + ModelCall Ledger)"]
    A5 --> GW
    GW -->|SELECT only| TXN[("Transaction Snapshot DB / Immutable DuckDB")]
    EVAL["ASSAYBench Evaluator"] --> LBL[("Isolated Labels (--labels-dir)")]
```

---

## Engineering Audit & Hardening Remediation (`Waves 1–4`)

Following an external security, correctness, and reliability audit of baseline commit `6bb91bd` (`21` findings: `7` Blockers, `10` High, `4` Medium), ASSAY was hardened systematically across four remediation waves. Every root cause below is documented with its implemented fix and regression test suite.

### Wave 1 — Authentication, Tenant Ownership & Immutable Artifacts (`Blockers 01–03`, `High 11`)

| Audit Finding & Severity | Root Cause in Baseline (`6bb91bd`) | Production Fix Implemented | Verified Module(s) |
| :--- | :--- | :--- | :--- |
| **Blocker 01 — Forgeable Identity & Missing Read Guards** | API authentication trusted spoofable `X-User-ID`/`X-User-Role` headers directly without validating identity or workspace membership; `GET` routes (`policies`, `datasets`, `runs`, `findings`, `evidence`, `reviews`) lacked `run:read` permission checks. | Replaced raw header trust with HMAC-SHA256 Bearer tokens (`Authorization: Bearer ...`) verified against `users` and `workspace_memberships` DB records, rejecting header mismatches with `HTTP 403` and enforcing `require_permission(ctx, "run:read")` and workspace ownership across every read and write endpoint. | [`auth.py`](backend/app/services/auth.py), [`deps.py`](backend/app/api/deps.py), API routers |
| **Blocker 02 — Unsafe Upload Sizing, Non-Atomic Revisions & Clause Offsets** | Policy uploads read unbounded payloads into memory, let corrupt/truncated PDF errors surface as unhandled exceptions (`500`), computed clause `char_start`/`char_end` misaligned with `raw_text`, and incremented `PolicyVersion`/`ControlVersion` versions without locks or rollback safety. | Implemented streaming-bounded uploads (`MAX_POLICY_BYTES = 10 MB`, `HTTP 413`), mapped corrupt PDF errors to `HTTP 400`, aligned clause character offsets cleanly with `raw_text`, and wrapped `PolicyVersion` + `ControlVersion` creation in `FOR UPDATE` serialized transactions with `MAX(version) + 1`. | [`policies.py`](backend/app/api/policies.py), [`ingestion.py`](backend/app/services/ingestion.py) |
| **Blocker 03 & High 11 — Mutable Shared Dataset Paths & Missing Byte Integrity** | Policy files lacked immutable byte persistence and external datasets accepted arbitrary `duckdb_path` references that could be mutated on disk between snapshots or runs. | Added immutable content-addressed policy byte storage (`assay_artifacts/policies/...`), opaque per-snapshot `.duckdb` publishing (`assay_artifacts/snapshots/...`), and mandatory SHA-256 verification inside `open_verified_snapshot_duckdb()` raising `HTTP 409` on tampered digests. | [`storage.py`](backend/app/services/storage.py), [`datasets.py`](backend/app/api/datasets.py) |

### Wave 2 — Audit Decision Correctness, Renamed Schemas & Benchmark Integrity (`Blockers 04–05`, `High 10, 15–17`, `Medium 18`)

| Audit Finding & Severity | Root Cause in Baseline (`6bb91bd`) | Production Fix Implemented | Verified Module(s) |
| :--- | :--- | :--- | :--- |
| **Blocker 04 & High 16 — Silent `20,000`-Row Truncation & Weak Reconciliation** | `execute_readonly_*` capped execution at `max_rows=20000`, silently dropping PO `#20,001+` violations while `reconcile_classifications` checked only in-memory row arithmetic without verifying the full snapshot entity set. | Added chunked cursor streaming (`stream_readonly_duckdb`/`postgres`, `fetchmany(2000)`), DuckDB `memory_limit` and `threading.Timer(..., conn.interrupt)` caps (`QUERY_TIMEOUT`), removed `20,000`-row truncation from execution (`max_rows=None`), and reconciled outputs against `_compute_snapshot_eligible_keys` (`expected_population_keys`). | [`sql_tool.py`](backend/app/tools/sql_tool.py), [`reconciliation.py`](backend/app/services/reconciliation.py), [`graph.py`](backend/app/orchestration/graph.py) |
| **Blocker 05 — Expired Exceptions, Partial History Blindness & Unpropagated Completeness** | Compiled SQL and `ASSAYBench` reference SQL honored `approved_exceptions` without checking `valid_from <= issued_at <= valid_to` or active `employee_authorizations`; `not_exists` and `temporal_ordering` branches omitted `:history_complete` `UNKNOWN` handling; `data_quality.py` accepted 1-row partial tables (`cnt > 0`) as complete. | Enforced date-bounded `approved_exceptions` + active `employee_authorizations` across all exemption branches, propagated `:history_complete` to every control family (`threshold`, `segregation_of_duties`, `temporal_ordering`), and upgraded data quality checks (`complete_for_control(ir)`, partial export density `< 50%`, expected PO count, and 12-month coverage). | [`sql_compiler.py`](backend/app/compiler/sql_compiler.py), [`reference_queries.py`](assaybench/ground_truth/reference_queries.py), [`data_quality.py`](backend/app/services/data_quality.py) |
| **High 10 — Renamed Physical Schemas & Non-First PK Failures** | `DEFAULT_ALLOWED_TABLES` blocked custom table names (`po_header`), and `inspect_schema_duckdb` assumed `cols[0]["name"]` was always the primary key. | Read real primary keys from `duckdb_constraints()` (supporting non-first and composite PKs), registered per-snapshot `authorized_tables`, and threaded `mappings` + `authorized_tables` end-to-end through `schema_mapper`, `test_designer`, `ast_guard`, `sql_compiler`, `data_quality`, and `evidence_tool`. | [`schema_tool.py`](backend/app/tools/schema_tool.py), [`ast_guard.py`](backend/app/compiler/ast_guard.py), [`schema_mapper.py`](backend/app/agents/schema_mapper.py) |
| **High 15 — Strict `ControlIR` Grammar, Currency, `any`/`all` & `C1`–`C7`** | `applicability.mode == "any"` was ignored, predicate currency filters were omitted, `before`/`after` temporal directions weren't differentiated cleanly, and `C1`–`C7` allowed incomplete IRs into execution. | Honored `mode` (`all` -> `AND`, `any` -> `OR`), enforced predicate currency matching and strict `before`/`after` SQL generation, and enforced fail-closed `strict_execution=True` (`C1`–`C7`) gates across extraction and pre-execution. | [`validator.py`](backend/app/compiler/validator.py), [`policy_interpreter.py`](backend/app/agents/policy_interpreter.py), [`sql_compiler.py`](backend/app/compiler/sql_compiler.py) |
| **High 17 & Medium 18 — Benchmark Date Skew, Collocated Labels & Scoring Inflation** | `p2p_generator.py` clustered generated POs in less than 12 months and stored labels next to dataset artifacts by default; `scoring.py` collapsed duplicate keys silently and excluded excess out-of-population `FAIL` predictions from `fp`. | Spread generated POs across all configured `period_months`, computed deterministic `canonical_data_sha256`, added `--scenario large` + `--labels-dir` isolation, rejected duplicate keys/invalid enums, counted excess out-of-population `FAIL` predictions in `fp`, and added `compare`/`report` CLI commands. | [`p2p_generator.py`](assaybench/generators/p2p_generator.py), [`scoring.py`](assaybench/metrics/scoring.py), [`evaluate.py`](assaybench/evaluate.py) |

### Wave 3 — Decoupled Verification, External Anchors & Provenance (`Blockers 06–07`, `High 08`)

| Audit Finding & Severity | Root Cause in Baseline (`6bb91bd`) | Production Fix Implemented | Verified Module(s) |
| :--- | :--- | :--- | :--- |
| **Blocker 06 — Self-Confirmation via Shared Executor Compiler & Incomplete Comparisons** | `verifier.py` imported `sql_compiler.compile_control_ir` as its fallback reconstruction, compared only status strings while ignoring evidence sets, and dropped verifier-only missed violations and round-1/round-2 replan history. | Extracted `CompiledQuery` into [`query_types.py`](backend/app/compiler/query_types.py), built orthogonal [`verifier_rules.py`](backend/app/agents/verifier_rules.py) with zero dependency on `sql_compiler.py` (emitting `NOT_VERIFIED` if unavailable), compared both status and provenance ID sets, and persisted verifier-only entities (`NOT_TESTED` / `DISPUTED` / `UNCERTAIN`) plus round-1 + round-2 replan provenance. | [`verifier.py`](backend/app/agents/verifier.py), [`verifier_rules.py`](backend/app/agents/verifier_rules.py), [`query_types.py`](backend/app/compiler/query_types.py), [`graph.py`](backend/app/orchestration/graph.py) |
| **Blocker 07 — Self-Forged Keys, Silent Empty Verification & Unanchored Tail Deletion** | Signing keys and verification lived together, empty 0-event runs returned `chain_valid=True` & `checkpoint_signature_valid=True`, and deleting trailing events or replacing policy/snapshot files wasn't caught externally. | Separated Ed25519 external signer config from public-key-only verification, published signed out-of-band `CheckpointAnchor` files (`{artifact_storage_dir}/anchors/{run_id}.anchor.json`), introduced explicit integrity states (`VERIFIED`, `EMPTY_UNANCHORED`, `UNANCHORED`, `TAMPERED`), and verified sequence tail, head `chain_hash`, `merkle_root`, and policy/snapshot file digests against anchors. | [`anchor.py`](backend/app/services/anchor.py), [`integrity.py`](backend/app/services/integrity.py), [`evidence.py`](backend/app/services/evidence.py) |
| **High 08 — Generic Provenance, Canonicalization Gaps & `O(N^2)` Merkle** | `source_record_ids` only contained the parent PO key, naive `datetime` objects weren't rejected strictly, `.00` monetary scale wasn't normalized consistently, and `compute_merkle_root` re-hashed all prior events on every append (`O(N^2)`). | Extracted actual contributing source PKs (`po_approvals`, `po_amendments`, `approved_exceptions`), introduced `CANONICAL_FORMAT_VERSION = "2.0"` rejecting naive `datetime`s and preserving monetary `Decimal` scale (`500000` == `500000.00`), and implemented an `O(log N)` incremental binary Merkle frontier (`advance_merkle_frontier` / `merkle_root_from_frontier`). | [`verifier_rules.py`](backend/app/agents/verifier_rules.py), [`integrity.py`](backend/app/services/integrity.py), [`anchor.py`](backend/app/services/anchor.py), [`evidence.py`](backend/app/services/evidence.py) |

### Wave 4 — Durable Outbox Worker, Review Locking, `H1`–`H8` Gates & Ops (`High 09, 12–14`, `Medium 19–21`)

| Audit Finding & Severity | Root Cause in Baseline (`6bb91bd`) | Production Fix Implemented | Verified Module(s) |
| :--- | :--- | :--- | :--- |
| **High 09 & Medium 19 — In-Process `BackgroundTasks`, `MemorySaver`, Retry Replay & Loose Transitions** | `POST /runs` launched `BackgroundTasks` in-process, `worker` in Compose was a stub `print(...)`, `graph.py` used volatile `MemorySaver()`, crash replay only checked `attempt == 1` (`idempotency_key` ignored post-repair `#2`), state transitions allowed pausing terminal runs, and `BudgetTracker` state wasn't restored cleanly. | Added durable `run_jobs` outbox consumed by [`worker.py`](backend/app/worker.py) (`FOR UPDATE SKIP LOCKED` leasing + heartbeats), built thread-isolated [`SqlAlchemyCheckpointSaver`](backend/app/orchestration/checkpointer.py) (`langgraph_checkpoints*`), added `find_latest_succeeded_attempt`, persisted incremental `BudgetTracker` state, enforced `409` on payload mismatch & invalid transitions (`pause`/`resume`/`cancel`), serialized `emit_workflow_event`, and added bounded live SSE `?follow=true`. | [`worker.py`](backend/app/worker.py), [`checkpointer.py`](backend/app/orchestration/checkpointer.py), [`checkpoints.py`](backend/app/orchestration/checkpoints.py), [`runs.py`](backend/app/api/runs.py) |
| **High 12 — Concurrent Review Race & Unenforced `H1`–`H8` Gates** | `submit_finding_review` checked `finding.version` in Python without DB `WHERE version = :v` or `uq_review_finding_version` (allowing two concurrent threads to both succeed), and runs jumped straight to `COMPLETED` with unreviewed findings or no `H8` Manager sign-off. | Executed atomic conditional `UPDATE findings SET version = version + 1 ... WHERE id = :id AND version = :expected` + `UniqueConstraint("finding_id", "finding_version")` (`409` guaranteed on Postgres race), and modeled `checkpoint_gates` (`H1`–`H8`) holding runs in `REVIEWING` until mandatory gates clear and `MANAGER` completes `POST /runs/{run_id}/signoff` (`Workpaper`). | [`findings.py`](backend/app/api/findings.py), [`runs.py`](backend/app/api/runs.py), [`app_models.py`](backend/app/models/app_models.py) |
| **High 13 & Medium 21 — Unscoped Lesson Pooling & Untyped Ambiguity Resolutions** | `_build_fail_contexts` flattened `approved_exceptions` strings across expired or unauthorized approvals, `retrieve_applicable_lessons` matched `{}` vacuously, and `/clarifications/{id}/resolve` accepted unvalidated dicts without reject/expire lesson APIs. | Rebuilt `_build_fail_contexts` and `retrieve_applicable_lessons` to reject `{}` patterns, enforce `approved_exceptions` date windows and active `employee_authorizations` (`approver_id`) against entity dates, preserve `original_classification`/`exemption_evidence_ids`, enforce typed Pydantic resolution schemas per `AmbiguityType`, and add `POST /lessons/{id}/reject` & `/expire`. | [`memory.py`](backend/app/services/memory.py), [`graph.py`](backend/app/orchestration/graph.py), [`ambiguity_detector.py`](backend/app/agents/ambiguity_detector.py), [`reviews.py`](backend/app/api/reviews.py) |
| **High 14 — Unwired Provider DI, Bypassed `ToolGateway`, Missing Fixtures & Empty Logs** | `policies.py` hardcoded `PolicyInterpreterAgent()` without DI, `run_audit_graph` called DuckDB tools directly without `ToolGateway` (`0` `ToolCall` rows), skipped `fixture_check_fn`, and dropped `ModelCall` / repair rationale persistence. | Added `get_model_provider()` FastAPI DI, routed `inspect_schema`, `validate_test_plan`, `run_sql`, `get_records`, and `search_lessons` through `ToolGateway`, enabled semantic `_build_fixture_check_fn`, and persisted `ModelCall` + `ExecutionAttempt.repair_rationale` rows. | [`llm.py`](backend/app/providers/llm.py), [`policies.py`](backend/app/api/policies.py), [`query_repair.py`](backend/app/agents/query_repair.py), [`graph.py`](backend/app/orchestration/graph.py) |
| **Medium 20 — Unfrozen Migrations, Missing `alembic.ini` in Docker & Incomplete CI** | `0001_initial_app_schema.py` called `Base.metadata.create_all`, `Dockerfile` omitted `alembic.ini` and `httpx`, Compose mounted stub worker + `npm install` without lockfile, `App.tsx` was static, and CI ran without Postgres/Redis/frontend checks. | Froze `0001_initial_app_schema.py` (`29` domain tables) + added `0002_wave4_operational_tables.py`, updated `Dockerfile`, `docker-compose.yml` (shared `assay_artifacts` volume + real `worker`), `frontend/src/App.tsx` (`/api/v1/health` fetch) + `package-lock.json`, and full Postgres 16 + Redis + Alembic + frontend CI jobs. | [`0001_initial_app_schema.py`](backend/migrations/versions/0001_initial_app_schema.py), [`0002_wave4_operational_tables.py`](backend/migrations/versions/0002_wave4_operational_tables.py), [`Dockerfile`](backend/Dockerfile), [`docker-compose.yml`](docker-compose.yml), [`ci.yml`](.github/workflows/ci.yml) |

---

## Core Technical Design

### 1. Policy Ingestion & `ControlIR` Compiler
* **Ingestion ([`ingestion.py`](backend/app/services/ingestion.py)):** Validates file signatures and bounded size (`10 MB`), rejects encrypted/corrupt/image-only PDFs cleanly (`HTTP 400`), stores raw bytes in content-addressed storage ([`storage.py`](backend/app/services/storage.py)), chunks with exact `raw_text` character spans, and categorizes clauses (`TESTABLE_CONTROL`, `DEFINITION`, `EXCEPTION`, `MANUAL_PROCEDURE`, `AMBIGUOUS`, `BACKGROUND`).
* **Typed `ControlIR` ([`control_ir.py`](backend/app/compiler/control_ir.py), [`validator.py`](backend/app/compiler/validator.py)):** Enforces strict typed predicates, rejects raw SQL substrings, and enforces `C1`–`C7` gates (`strict_execution=True` validates physical columns, currency consistency, direction, and compilability).
* **Deterministic Compiler ([`sql_compiler.py`](backend/app/compiler/sql_compiler.py)):** Compiles `threshold`, `segregation_of_duties`, and `temporal_ordering` controls over standard or renamed physical schemas (`mappings`, `authorized_tables`), applying point-in-time `po_amendments`, active `employee_authorizations`, date-bounded `approved_exceptions` (`EXEMPT`), and `:history_complete` `UNKNOWN` handling.

### 2. Defense-in-Depth Execution & `ToolGateway`
* **SQLGlot AST Guard ([`ast_guard.py`](backend/app/compiler/ast_guard.py)):** Restricts queries to single-statement read-only `SELECT`/CTE trees over per-snapshot `authorized_tables` and safe functions.
* **Database Isolation ([`init-transaction-readonly.sql`](infrastructure/postgres/init-transaction-readonly.sql), [`session.py`](backend/app/db/session.py)):** Enforces `assay_ro` `SELECT`-only access with `default_transaction_read_only = on` alongside isolated immutable snapshot DuckDB files verified via SHA-256 on open.
* **Streaming & Evidence Fetch ([`sql_tool.py`](backend/app/tools/sql_tool.py), [`evidence_tool.py`](backend/app/tools/evidence_tool.py)):** Streams full populations cleanly (`fetchmany(2000)`, memory limit + interrupt timer), reconciles exact snapshot eligible keys, and redacts sensitive fields (`account_id`, `gstin`, `pan`, `email`, `phone`).

### 3. Outbox Orchestration, Blind Verification & Anchored Integrity
* **Leased Outbox & Checkpointing ([`worker.py`](backend/app/worker.py), [`checkpointer.py`](backend/app/orchestration/checkpointer.py), [`graph.py`](backend/app/orchestration/graph.py)):** API enqueues `RunJob` atomically; `worker.py` claims leases with `FOR UPDATE SKIP LOCKED`, heartbeats leases, recovers crashed workers, checkpoints LangGraph state in Application DB, and persists `BudgetTracker`, `ModelCall`, `ToolCall`, and `ExecutionAttempt.repair_rationale` rows.
* **Orthogonal Agent 5 ([`verifier.py`](backend/app/agents/verifier.py), [`verifier_rules.py`](backend/app/agents/verifier_rules.py)):** Reconstructs independent SQL without importing `sql_compiler.py`, checks full status + provenance sets, persists missed violations, and preserves multi-round replan comparisons.
* **Anchored Ledger ([`anchor.py`](backend/app/services/anchor.py), [`integrity.py`](backend/app/services/integrity.py), [`evidence.py`](backend/app/services/evidence.py)):** Canonicalizes evidence (`v2.0`), updates an `O(log N)` Merkle frontier, publishes externally signed `CheckpointAnchor` manifests verified via public key only, and detects trailing truncation, local hash forgery, empty unanchored runs, and tampered on-disk policy/snapshot artifacts.

---

## Quickstart

### Prerequisites
* Python `3.11+`
* Node.js `20+` (for frontend build)
* Docker Desktop / Docker Engine (for PostgreSQL dual-DB, Redis, containerized API & outbox worker)

### 1. Create Environment & Install Dependencies
```bash
git clone https://github.com/navyarangwani/ASSAY.git
cd ASSAY
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

pip install -e ".[dev]"
```

### 2. Start Isolated Databases, Apply Migrations & Launch Worker
> **Note:** Local Docker Compose maps `application-db` to host port **`55432`** and `transaction-db` to **`55433`** to avoid colliding with native PostgreSQL on `5432`.

```bash
cp .env.example .env
docker compose up -d application-db transaction-db redis
alembic upgrade head
```

Run the API and outbox worker locally (or run the full Compose stack with `docker compose up -d --build`):
```bash
# Terminal 1 — FastAPI API Server
uvicorn backend.app.main:app --reload --port 8000

# Terminal 2 — Durable Outbox Worker
python -m backend.app.worker
```

Verify dual-DB health and read-only enforcement:
```bash
curl http://localhost:8000/api/v1/health
# {"status":"ok","application_db":true,"transaction_db_readonly":true}
```

### 3. Generate an `ASSAYBench` Snapshot & Run Verification Suite
```bash
python -m assaybench.evaluate generate --seed 42 --scenario standard --output-dir assaybench/artifacts --labels-dir assaybench/labels
ruff format --check backend assaybench
ruff check backend assaybench
mypy backend/app assaybench
pytest -v
```

---

## Implemented API Surface (`/api/v1`)

All protected routes require `Authorization: Bearer <token>` (issued via `issue_access_token`) plus matching `X-Workspace-ID` and `workspace_memberships` RBAC verification.

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/v1/health` | Verifies Application DB connectivity and `assay_ro` read-only enforcement |
| `POST` | `/api/v1/policies` | Streaming-bounded upload (`.pdf`/`.txt`/`.md`), immutable bytes, atomic `PolicyVersion` & `ControlVersion` extraction via DI provider |
| `GET` | `/api/v1/policies` | Lists workspace policies (`run:read`) |
| `GET` | `/api/v1/policies/{id}` | Retrieves policy metadata (`run:read`) |
| `GET` | `/api/v1/policies/{id}/versions` | Lists immutable `PolicyVersion` history |
| `GET` | `/api/v1/policies/{id}/controls` | Lists extracted `ControlVersion` IRs |
| `POST` | `/api/v1/clarifications/{id}/resolve` | Resolves `H1` ambiguity with typed schemas, validates IR, bumps `control_version`, clears `H1` gate |
| `POST` | `/api/v1/datasets` | Registers external DuckDB snapshot (`authorized_tables`, SHA-256 content hash, schema fingerprint) |
| `POST` | `/api/v1/datasets/generate` | Generates and registers a seeded `ASSAYBench` snapshot |
| `GET` | `/api/v1/datasets/{id}/schema` | Inspects allowlisted physical tables & real PK constraints |
| `GET` | `/api/v1/datasets/{id}/quality` | Runs data quality & density completeness pre-flight |
| `POST` | `/api/v1/runs` | Enqueues durable `RunJob` (`202 Accepted`); enforces `409` on `idempotency_key` parameter mismatch |
| `GET` | `/api/v1/runs` | Lists workspace audit runs |
| `GET` | `/api/v1/runs/{id}` | Retrieves run status and persisted budget usage |
| `GET` | `/api/v1/runs/{id}/controls` | Lists per-control execution state and status counts |
| `GET` | `/api/v1/runs/{id}/gates` | Lists `H1`–`H8` `CheckpointGate` statuses for the run |
| `POST` | `/api/v1/runs/{id}/gates/{gate_id}/resolve` | Resolves explicit human checkpoint gate (`APPROVED` / `REJECTED` / `WAIVED`) |
| `POST` | `/api/v1/runs/{id}/signoff` | `H8` Manager workpaper sign-off transitioning `REVIEWING` -> `COMPLETED` once mandatory gates clear |
| `GET` | `/api/v1/runs/{id}/events` | Replays monotonic SSE events (`Last-Event-ID`, `from_sequence`, bounded live `?follow=true`) |
| `POST` | `/api/v1/runs/{id}/pause` | Pauses pausable run (`409` on invalid terminal states) |
| `POST` | `/api/v1/runs/{id}/resume` | Resumes paused/clarified run (`409` on invalid states) & re-enqueues `RunJob` |
| `POST` | `/api/v1/runs/{id}/cancel` | Cancels non-terminal run and pending jobs (`409` on terminal states) |
| `GET` | `/api/v1/runs/{run_id}/findings` | Lists workspace-scoped findings (filterable by `lifecycle_status`) |
| `GET` | `/api/v1/findings/{finding_id}` | Retrieves finding detail, Agent 5 verification records, and review history |
| `POST` | `/api/v1/findings/{finding_id}/reviews` | Appends HITL decision (`ACCEPT`/`REJECT`/`ESCALATE`) via atomic conditional SQL `UPDATE` + `uq_review_finding_version` (`409` on concurrent race) |
| `GET` | `/api/v1/findings/{finding_id}/evidence` | Retrieves sealed `EvidenceRecord` payloads, hashes, and checkpoint flags |
| `GET` | `/api/v1/runs/{run_id}/integrity` | Verifies chain links, `O(log N)` Merkle root, external `CheckpointAnchor` signature, and artifact digests (`VERIFIED` / `EMPTY_UNANCHORED` / `UNANCHORED` / `TAMPERED`) |
| `GET` | `/api/v1/reviews/pending` | Returns unified queue of pending `H1` clarifications, `H5`/`H6` findings, and `H7` lessons |
| `GET` | `/api/v1/lessons` | Lists scoped `ReviewerLesson` entries in the workspace |
| `POST` | `/api/v1/lessons` | Proposes a scoped exception lesson linked to an underlying `Review` |
| `POST` | `/api/v1/lessons/{lesson_id}/approve` | Approves a proposed lesson (`REVIEWER`) |
| `POST` | `/api/v1/lessons/{lesson_id}/reject` | Rejects a proposed lesson (`REVIEWER`) |
| `POST` | `/api/v1/lessons/{lesson_id}/revoke` | Revokes an active lesson (`MANAGER`) |
| `POST` | `/api/v1/lessons/{lesson_id}/expire` | Expires a lesson immediately (`MANAGER`) |

---

## Verification & Measured Results

All checks below were executed cleanly on the hardened repository after final edits:

* **Static Analysis, Type Safety & Secrets:**
  * `ruff format --check backend assaybench`: **`75 files already formatted`**
  * `ruff check backend assaybench`: **`All checks passed!`**
  * `mypy backend/app assaybench`: **`Success: no issues found in 54 source files`**
  * `gitleaks detect --no-git` (scanned `backend`, `frontend/src`, `frontend/package-lock.json`, `.github`): **`0` leaks found**
* **Automated Test Suite (`pytest -v`):** **`67 / 67` passed in `16.69s`** (`0` failed, `0` skipped), including live PostgreSQL tests and Waves 1–4 regression suites:
  * **Stage 1–3 Core + Live Postgres:** Frozen `0001` (`30` tables) & head `0002` (`35` tables) Alembic offline DDL + live `alembic upgrade head`, `assay_ro` write denial, `/api/v1/health`, `C1`–`C7`, `SQLGlot` AST guard, 10k-PO `ASSAYBench` ground-truth precision/recall, bounded repair, `ToolGateway`, blind verifier + replan, concurrent 4-thread Postgres genesis sealing, and canonical JSON edge cases.
  * **Wave 1 (`test_wave1_inputs_and_ownership.py`):** 2-workspace role permission matrix across all roles (`ANALYST`, `REVIEWER`, `MANAGER`, `ADMINISTRATOR`, `SERVICE_ACCOUNT`), Bearer/header mismatch (`403`), `10 MB` streaming upload cap (`413`), corrupt PDF (`400`), live PostgreSQL atomic revision concurrency, and immutable `.duckdb` snapshot digest tamper detection (`409`).
  * **Wave 2 (`test_wave2_decision_correctness.py`):** `19,999`/`20,000`/`20,001` full-population persistence (preserving row `#20,001`), expired/future exceptions & partial export `UNKNOWN` detection, renamed schema (`po_header`/`net_value` with non-first `order_id` PK) E2E execution, `all`/`any`/currency/`before`/`after`/timeout compiler tests, 12-month reproducible rebuilds, and excess `FAIL` FP scoring.
  * **Wave 3 (`test_wave3_verifier_and_evidence.py`):** AST-verified zero dependency from verifier on `sql_compiler.py`, independent FP removal/TP retention + `NOT_VERIFIED` fallback + evidence-set `DISPUTED`, verifier-only entity persistence + real source PK provenance + replan retention, public-key-only external anchor verification catching trailing deletion & tampered policy/snapshot files, naive datetime rejection (`v2.0`), and `O(log N)` Merkle equivalence (`N=1..65`).
  * **Wave 4 (`test_wave4_worker_gates_and_governance.py`):** Decoupled outbox dispatch + worker lease crash/steal recovery + post-repair `#2` replay without re-execution + Postgres checkpoint tables + `409` state guards + SSE follow, **live PostgreSQL simultaneous 2-thread `409` reviewer locking**, full `H1`/`H5`/`H8` gate completion lifecycle (`Workpaper`), expired/unauthorized exception rejection & typed `AmbiguityType` clarifications, `/lessons` `reject`/`expire`, DI `get_model_provider()`, semantic fixture pre-flight, and `ToolCall`/`ModelCall` ledger persistence.
* **Container, Migration & Frontend Verification:**
  * `frontend`: `npm install && npm run build` (`tsc && vite build`) built cleanly in `374ms`.
  * `docker compose config --quiet` and `docker compose build api worker` exited `0`; live `docker compose up -d api worker` started `assay-api-1` (`healthy`, running `alembic upgrade head`) and `assay-worker-1` (`python -m backend.app.worker`), with `GET http://localhost:8000/api/v1/health` returning `{"status":"ok","application_db":true,"transaction_db_readonly":true}`.
* **`ASSAYBench` 10,000-PO Standard Manifest (`seed=42`, `--scenario standard`):**
  * `purchase_orders = 10000`, `period_months = 12`, `planted_fail_count = 178`, `total_labels = 32022`, `canonical_data_sha256 = 502c726f572890c6198912a7fefa1d816dcdff65727e7fd9cf6a728117251389`.

---

## Repository Structure

```text
assay/
  .github/workflows/  # CI workflow: Postgres 16 dual-DB, Redis, ruff, mypy, alembic, pytest, frontend build & gitleaks
  backend/
    app/
      agents/         # Agents 1-5 (interpreter, ambiguity, mapper, designer, verifier + verifier_rules) & query_repair
      api/            # FastAPI routers (policies, datasets, runs, findings, reviews, evidence) & Bearer/RBAC deps
      compiler/       # Typed ControlIR, C1-C7 validator, query_types, SQLGlot compiler & AST guard
      config/         # Env settings, budget profiles, role permissions
      db/             # Dual-DB SQLAlchemy engines (application-db + transaction-readonly)
      models/         # 34 Application DB ORM models (29 domain + 5 Wave 4 operational tables)
      orchestration/  # LangGraph AuditState, StateGraph, SqlAlchemyCheckpointSaver, checkpoints & monotonic events
      prompts/        # SHA-256 versioned prompt registry
      providers/      # Tiered ModelProviderAdapter, HTTP transport & get_model_provider DI
      schemas/        # Canonical domain enums
      services/       # Auth, storage, ingestion, data quality, reconciliation, budgets, anchor, evidence, integrity, memory
      tools/          # Server-enforced ToolGateway, schema profiling, streaming read-only SQL & evidence fetchers
      worker.py       # Durable PostgreSQL SKIP LOCKED outbox worker with lease heartbeats
    migrations/       # Alembic environment + frozen 0001 initial schema + 0002 Wave 4 operational tables
    tests/            # Unit, compiler fixture/mutation, API security, Stage 2-3, live Postgres & Waves 1-4 tests
  assaybench/         # 20-table P2P schema, seeded 12-month generator, isolated reference SQL & CLI
  frontend/           # React + TypeScript + Vite shell wired to live /api/v1/health + locked package-lock.json
  infrastructure/     # PostgreSQL read-only role initialization script
  docs/               # Architecture Decision Records (ADRs) & threat model
  docker-compose.yml  # Local application-db, transaction-db, redis, api, worker (outbox), frontend
```

## Documentation
* [ADR-001: Typed Control Intermediate Representation](docs/architecture/ADR-001-control-ir.md)
* [ADR-002: Key Architectural Decisions (ADR-002 to ADR-010)](docs/architecture/ADR-002-key-decisions.md)
* [V1 Threat Model & Trust Boundaries](docs/security/threat-model.md)
