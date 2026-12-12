# ASSAY — Autonomous Controls-Testing, Evidence Verification & Audit Governance

[![ASSAY CI](https://github.com/navyarangwani/ASSAY/actions/workflows/ci.yml/badge.svg)](https://github.com/navyarangwani/ASSAY/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776AB)](pyproject.toml)
[![Build Status](https://img.shields.io/badge/stage-3%20of%205%20complete-brightgreen)](#implementation-roadmap)

**ASSAY** is an experimental, open, and reproducible **policy-to-test compilation and verification platform** for procure-to-pay (P2P) internal controls. Instead of asking an LLM to emit unvalidated SQL or act as an opaque auditor, ASSAY compiles natural-language control policies into a typed Intermediate Representation (`ControlIR`), validates semantics across deterministic gates (`C1`–`C7`), executes AST-guarded read-only SQL over full transaction populations, challenges findings via a two-stage blind adversarial verifier, seals evidence in a SHA-256 hash chain with Ed25519-signed checkpoints, and enforces human-in-the-loop accountability.

> **Core Engineering Principle:** AI proposes; deterministic software validates; independent verification challenges; humans remain accountable.

---

## Why ASSAY (Architecture Thesis)

| Design Choice | Rejected Alternative | Why ASSAY Takes This Approach |
| :--- | :--- | :--- |
| **Typed `ControlIR`** | Direct LLM Policy-to-SQL | Makes policy semantics inspectable, type-checked, and testable against micro-fixtures before any query runs ([ADR-001](docs/architecture/ADR-001-control-ir.md)). |
| **3-Store Isolation** | Shared R/W database | Separates the controlled-write Application DB, an enforced `SELECT`-only Transaction DB (`assay_ro`), and an isolated Evaluation Label Store never exposed to agents. |
| **SQLGlot AST Guard** | Keyword regex filters | Parses SQL into an AST and allows strictly one `SELECT` with read-only CTEs over allowlisted tables and functions—backed by PostgreSQL `default_transaction_read_only = on`. |
| **Blind Adversarial Verifier** | Self-reviewing single agent | Agent 5 reconstructs control logic without seeing executor SQL or findings before comparing outcomes, flagging missed violations and disagreements for bounded replan or human review. |
| **Tamper-Evident Evidence** | Mutable JSON logs | Canonicalizes evidence records (`Decimal`, UTC timestamps, sorted IDs), links records into a locked SHA-256 hash chain with Merkle roots, and signs checkpoints with Ed25519. |
| **Scoped Expiring Memory** | Free-text prompt memory | Approved `ReviewerLesson` exemptions only apply (`FAIL` -> `EXEMPT`) when exact pattern keys, verified evidentiary conditions, supporting evidence IDs, `policy_version`, and validity dates match. |
| **Abstention Preservation** | Silent `PASS`/`FAIL` guesses | Missing or incomplete evidence yields `UNKNOWN` (never `PASS`), and `ASSAYBench` scores `decision_coverage` separately from recall to prevent abstention gaming. |

---

## System Architecture

```mermaid
flowchart LR
    UI["Client / Operations UI"] --> API["FastAPI Gateway (/api/v1)"]
    API --> LG["LangGraph Orchestrator (AuditState)"]

    subgraph Pipeline["Compilation, Execution & Verification Pipeline (Implemented)"]
        ING["PDF / Text Ingestion (PyMuPDF)"] --> A1["Agent 1: Policy Interpreter"]
        A1 --> IR["Typed ControlIR + Gates C1-C7"]
        IR --> A2["Agent 2: Ambiguity Detector"]
        A2 -->|Ambiguous| H1["Checkpoint H1 (Human Clarification)"]
        A2 -->|Clear| A3["Agent 3: Schema Mapper"]
        A3 --> A4["Agent 4: Test Designer"]
        A4 --> COMP["Deterministic SQL Compiler / Bounded Repair"]
        COMP --> AST["SQLGlot AST Guard + Reconciliation"]
        AST --> A5["Agent 5: Blind Adversarial Verifier + Bounded Replan"]
        A5 --> EV["Evidence Collector + SHA-256 Chain + Ed25519 Signer"]
        EV --> MEM["Scoped ReviewerLesson Retrieval + HITL Queue"]
    end

    LG --> Pipeline
    AST --> GW["Restricted Tool Gateway"]
    A5 --> GW
    GW -->|SELECT only| TXN[("Transaction Snapshot DB (assay_ro / DuckDB)")]
    LG --> APP[("Application DB (29 Tables, PostgreSQL)")]
    EVAL["ASSAYBench Evaluator"] --> LBL[("Isolated Ground-Truth Labels")]
```

---

## Implementation Roadmap

ASSAY is being built incrementally in 5 stages with explicit verification gates at every step:

| Stage | Scope & Phases | Status | Key Modules |
| :--- | :--- | :--- | :--- |
| **Stage 1** | Contracts, Threat Model, Dual-DB Isolation (29 App Tables), `ASSAYBench` P2P Generator, `ControlIR`, `SQLGlot` Compiler & AST Guard, Reconciliation (`Phases 0–3`) | **Implemented & Verified** | `backend/app/compiler/`, `backend/app/models/`, `assaybench/`, `docs/` |
| **Stage 2** | PyMuPDF Ingestion, Tiered LLM Adapter, Prompt Registry, Agents 1–4, Server Tool Gateway, 11-Check Data Quality Pre-Flight, Bounded SQL Repair, Budget Reservation, LangGraph Orchestration & `/api/v1` API + SSE (`Phases 4–7`) | **Implemented & Verified** | `backend/app/agents/`, `backend/app/api/`, `backend/app/orchestration/`, `backend/app/services/` |
| **Stage 3** | Agent 5 Blind Adversarial Verifier, Bounded Disagreement Replan, Canonical Evidence Collector + Concurrent Genesis-Locked SHA-256 Hash Chain + Ed25519 Signed Checkpoints, HITL Finding Reviews (`HTTP 409` optimistic locking), Scoped Expiring Reviewer Memory (`Phases 8–10`) | **Implemented & Verified** | `backend/app/agents/verifier.py`, `backend/app/services/evidence.py`, `backend/app/services/integrity.py`, `backend/app/services/memory.py`, `backend/app/api/findings.py`, `backend/app/api/reviews.py`, `backend/app/api/evidence.py`, `backend/app/tools/evidence_tool.py` |
| **Stage 4** | Full P2P Violation Catalogue (`V03`, `V04`, `V06`, `V08`–`V10`) & Versioned India Compliance Pack (GST, TDS 1961/2025 transition, MSMED 45-day resolver) (`Phases 11–12`) | **Planned** | — |
| **Stage 5** | 10-Page React Operations Console, Deterministic Workpapers, 13-File Governance Bundle, Restricted MCP Server, `B0`–`B5` Ablations & Hosted Demo (`Phases 13–16`) | **Planned** | — |

---

## Core Technical Design (Implemented)

### 1. Policy Ingestion & `ControlIR` Compiler
* **Ingestion ([`ingestion.py`](backend/app/services/ingestion.py)):** Validates file signatures/size, rejects encrypted or image-only PDFs (`OCR unsupported` in V1), hashes raw bytes into immutable `PolicyVersion`s (reusing identical SHA-256 uploads), chunks by section/paragraph, and categorizes every clause (`TESTABLE_CONTROL`, `DEFINITION`, `EXCEPTION`, `MANUAL_PROCEDURE`, `AMBIGUOUS`, `BACKGROUND`) to expose coverage gaps.
* **Typed `ControlIR` ([`control_ir.py`](backend/app/compiler/control_ir.py), [`validator.py`](backend/app/compiler/validator.py)):** Enforces typed predicates across comparison, aggregation, relationship, temporal, and logical operators while rejecting raw SQL substrings inside IR fields. Gates `C1`–`C7` verify exact source quote substrings (`C1`), semantic completeness (`C2`), currency/type compatibility (`C3`), unresolved ambiguity (`C4`), grammar expressibility (`C5`), schema compatibility (`C6`), and executability (`C7`).
* **Deterministic Compiler ([`sql_compiler.py`](backend/app/compiler/sql_compiler.py)):** Compiles threshold, segregation-of-duties, and temporal controls into parameterized CTE queries that reconstruct point-in-time PO values from `po_amendments`, validate date-effective `employee_authorizations`, preserve unapproved POs via `LEFT JOIN`, honor `approved_exceptions` (`EXEMPT`), and emit `UNKNOWN` when `history_complete` is false.

### 2. Defense-in-Depth Execution & Tool Gateway
* **SQLGlot AST Guard ([`ast_guard.py`](backend/app/compiler/ast_guard.py)):** Parses generated SQL and rejects multi-statements, DML/DDL/`COPY`, cross-schema access, unallowlisted tables, and unallowlisted functions (`pg_read_file`, `dblink`, etc.).
* **Database Role Isolation ([`init-transaction-readonly.sql`](infrastructure/postgres/init-transaction-readonly.sql), [`session.py`](backend/app/db/session.py)):** Transaction queries connect via `assay_ro` with `SELECT`-only grants, `default_transaction_read_only = on`, and `30s` statement timeouts.
* **Pagination & Evidence Fetch ([`sql_tool.py`](backend/app/tools/sql_tool.py), [`evidence_tool.py`](backend/app/tools/evidence_tool.py)):** `ExecutionResult` computes `counts_summary` over the full eligible population before slicing detail rows (`max_rows`, `offset`, `truncated`). `get_records_duckdb` and `get_records_postgres` retrieve bounded entity evidence while redacting sensitive attributes (`account_id`, `gstin`, `pan`, `email`, `phone`).
* **Server-Gated Tooling & Data Quality ([`gateway.py`](backend/app/tools/gateway.py), [`schema_tool.py`](backend/app/tools/schema_tool.py), [`data_quality.py`](backend/app/services/data_quality.py)):** Agents invoke allowlisted tools through `ToolGateway` (logging every `ToolCall` and injecting server-derived `workspace_id`), mask sensitive columns during profiling, and run 11 pre-flight data quality checks before execution.

### 3. Bounded Repair, Budgets & LangGraph Orchestration
* **Self-Repair & Budget Reservation ([`query_repair.py`](backend/app/agents/query_repair.py), [`budget_tracker.py`](backend/app/services/budget_tracker.py)):** Reserves cost/call quotas prior to LLM calls, maps failures to 10 typed `ExecutionErrorCode`s, halts immediately on `PERMISSION_DENIED` security violations or repeated identical SQL hashes, and reconciles `Eligible = PASS + FAIL + UNKNOWN + EXEMPT + NOT_TESTED`.
* **Stateful Orchestration ([`graph.py`](backend/app/orchestration/graph.py), [`checkpoints.py`](backend/app/orchestration/checkpoints.py)):** `AuditState` stores lightweight references only. Idempotency keys (`{run_id}:{control_id}:{control_version}:{attempt}:{stage}`) prevent duplicate execution on crash replay, and monotonic `WorkflowEvent`s support reconnectable SSE streams.

### 4. Two-Stage Blind Verification & Tamper-Evident Evidence
* **Agent 5 Blind Adversarial Verifier ([`verifier.py`](backend/app/agents/verifier.py), [`graph.py`](backend/app/orchestration/graph.py)):** Stage 1 reconstructs an independent verification query from `ControlIR` and inspected schema with executor SQL and findings completely withheld. Stage 2 verifies every `FAIL`/`UNKNOWN` finding plus full or seeded sampled `PASS` populations, catching both missed violations (`DISPUTED`) and executor disagreements (`REJECTED`). When disagreement persists after a single bounded replan on the frozen snapshot, the finding stays in `AWAITING_REVIEW` alongside the `REJECTED` verification record so human reviewers inspect both signals.
* **Canonical Integrity & Sealed Chain ([`integrity.py`](backend/app/services/integrity.py), [`evidence.py`](backend/app/services/evidence.py)):**
  * Normalizes payloads deterministically (`Decimal` exact strings, `-0.0` normalization, UTC timestamps, sorted `source_record_ids`, rejection of `NaN`/`Inf`, naive datetimes, and key-coercion collisions).
  * `collect_and_seal_evidence()` acquires a `FOR UPDATE` lock on the parent `AuditRun` row (serializing `sequence = 1` genesis creation across concurrent workers) and locks the latest `EvidenceEvent` chain head before computing `chain_hash`, binary SHA-256 `merkle_root`, and an Ed25519 checkpoint signature.
  * `verify_run_integrity()` recomputes hashes, detects missing/reordered sequences, modified payloads, broken chain links, and invalid Ed25519 signatures (`E2E-007`).

### 5. Human-in-the-Loop Accountability & Controlled Reviewer Memory
* **Optimistic-Locked Review Queue ([`findings.py`](backend/app/api/findings.py), [`reviews.py`](backend/app/api/reviews.py)):** Reviewers (`REVIEWER`) and managers (`MANAGER`) inspect findings (`ACCEPT`, `REJECT`, `ESCALATE`), clarifications, and lesson proposals through workspace-scoped endpoints. `POST /api/v1/findings/{id}/reviews` checks `finding_version` and rejects stale concurrent submissions with HTTP `409 Conflict` while appending immutable `Review` records and incrementing versions.
* **Scoped Expiring Reviewer Memory ([`memory.py`](backend/app/services/memory.py), [`graph.py`](backend/app/orchestration/graph.py)):** Approved `ReviewerLesson` rules are never injected into free-form prompts. During `run_audit_graph()`, `retrieve_applicable_lessons()` checks each `FAIL` context against approved lessons scoped by `(workspace_id, control_id, policy_version)` and valid date bounds (`valid_from <= now <= valid_until`), downgrading a finding to `EXEMPT` only when all `pattern` keys match, all `required_conditions` are verified true, and `supporting_evidence_ids` are non-empty (`E2E-006`). Policy updates automatically mark prior-version lessons for `REVALIDATION_REQUIRED`.

### 6. `ASSAYBench` Synthetic Benchmark
* **Coherent P2P Generator ([`p2p_generator.py`](assaybench/generators/p2p_generator.py)):** Generates 20 linked P2P tables (`DECIMAL(18,2)`, timezone-aware timestamps, date-effective authority, `po_amendments`, `approved_exceptions`), plants overlapping violations (`V01` missing second approval, `V02` self-approval, `V05` payment before receipt, `V07` approval after issuance) plus boundary look-alikes (`500,000.00`), and confirms ground-truth labels via independent DuckDB reference SQL ([`reference_queries.py`](assaybench/ground_truth/reference_queries.py)).

---

## Quickstart

### Prerequisites
* Python `3.11+`
* Docker Desktop / Docker Engine (for PostgreSQL dual-DB + Redis)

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

### 2. Start Isolated Databases & Apply Migrations
> **Note:** Local Docker Compose maps `application-db` to host port **`55432`** and `transaction-db` to **`55433`** to avoid colliding with native PostgreSQL on `5432`.

```bash
cp .env.example .env
docker compose up -d application-db transaction-db redis
alembic upgrade head
```

### 3. Run the API Server
```bash
uvicorn backend.app.main:app --reload --port 8000
```
Verify dual-DB health and read-only enforcement:
```bash
curl http://localhost:8000/api/v1/health
# {"status":"ok","application_db":true,"transaction_db_readonly":true}
```

### 4. Generate & Inspect an `ASSAYBench` Snapshot
```bash
python -m assaybench.evaluate generate --seed 42 --scenario standard --output-dir assaybench/artifacts
```

### 5. Run Verification Suite
```bash
ruff format --check backend assaybench
ruff check backend assaybench
mypy backend/app assaybench
pytest -v
```

---

## Implemented API Surface (`/api/v1`)

All routes enforce `X-Workspace-ID`, `X-User-ID`, and `X-User-Role` authentication/RBAC headers and tenant-scoped queries.

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/v1/health` | Verifies Application DB connectivity and `assay_ro` read-only enforcement |
| `POST` | `/api/v1/policies` | Uploads readable `.pdf`/`.txt`/`.md`, hashes version, extracts & classifies clauses |
| `GET` | `/api/v1/policies` | Lists workspace policies |
| `GET` | `/api/v1/policies/{id}` | Retrieves policy metadata |
| `GET` | `/api/v1/policies/{id}/versions` | Lists immutable `PolicyVersion` history |
| `GET` | `/api/v1/policies/{id}/controls` | Lists extracted `ControlVersion` IRs |
| `POST` | `/api/v1/clarifications/{id}/resolve` | Resolves `H1` ambiguity (`REVIEWER`/`MANAGER` only) and increments `control_version` |
| `POST` | `/api/v1/datasets` | Registers an external DuckDB snapshot + schema fingerprint |
| `POST` | `/api/v1/datasets/generate` | Generates and registers a seeded `ASSAYBench` snapshot |
| `GET` | `/api/v1/datasets/{id}/schema` | Inspects allowlisted physical tables & columns |
| `GET` | `/api/v1/datasets/{id}/quality` | Runs 11 pre-flight data quality checks |
| `POST` | `/api/v1/runs` | Idempotently starts an async LangGraph audit run (`202 Accepted`) |
| `GET` | `/api/v1/runs` | Lists workspace audit runs |
| `GET` | `/api/v1/runs/{id}` | Retrieves run status and reconciled budget usage |
| `GET` | `/api/v1/runs/{id}/controls` | Lists per-control execution state and status counts |
| `GET` | `/api/v1/runs/{id}/events` | Streams/replays monotonic SSE events (`Last-Event-ID` / `from_sequence`) |
| `POST` | `/api/v1/runs/{id}/pause` | Pauses active run |
| `POST` | `/api/v1/runs/{id}/resume` | Resumes paused/clarified run |
| `POST` | `/api/v1/runs/{id}/cancel` | Cancels run |
| `GET` | `/api/v1/runs/{run_id}/findings` | Lists workspace-scoped findings (filterable by `lifecycle_status`) |
| `GET` | `/api/v1/findings/{finding_id}` | Retrieves finding detail, Agent 5 verification records, and review history |
| `POST` | `/api/v1/findings/{finding_id}/reviews` | Appends HITL decision (`ACCEPT`/`REJECT`/`ESCALATE`) with HTTP `409` optimistic locking |
| `GET` | `/api/v1/findings/{finding_id}/evidence` | Retrieves sealed `EvidenceRecord` payloads, hashes, and Ed25519 checkpoint flags |
| `GET` | `/api/v1/runs/{run_id}/integrity` | Recomputes SHA-256 chain links, Merkle roots, and Ed25519 signatures for tamper detection |
| `GET` | `/api/v1/reviews/pending` | Returns unified queue of pending `H1` clarifications, `H5`/`H6` findings, and `H7` lessons |
| `GET` | `/api/v1/lessons` | Lists scoped `ReviewerLesson` entries in the workspace |
| `POST` | `/api/v1/lessons` | Proposes a scoped exception lesson linked to an underlying `Review` |
| `POST` | `/api/v1/lessons/{lesson_id}/approve` | Approves a proposed lesson (`REVIEWER`/`MANAGER`) |
| `POST` | `/api/v1/lessons/{lesson_id}/revoke` | Revokes an active lesson (`REVIEWER`/`MANAGER`) |

---

## Verification & Measured Results

All checks below were executed on the current repository state (and verified in GitHub Actions CI):

* **Static Analysis & Secret Scanning:** `ruff format --check` (`62 files already formatted`), `ruff check` (`All checks passed!`), `mypy backend/app assaybench` (`Success: no issues found in 47 source files`), plus GitHub Actions `secret-scan` (`gitleaks` v8.24.3, `0` leaks across full history).
* **Automated Test Suite (`pytest -v`):** **`50 / 50` passed** (`5.56s` verbose / `7.85s` quiet, `0` skipped), covering:
  * **Stage 1 Foundations:** Live Docker Compose PostgreSQL dual-DB migration (`29` app tables + `alembic_version`), `assay_ro` write denial (`INSERT`/`UPDATE`/`DELETE`/`CREATE`), real `/api/v1/health`, `ControlIR` `C1`–`C7` gate validation, `SQLGlot` attack rejection, 9 `P2P-001` micro-fixtures, `po_amendments` point-in-time logic, metamorphic invariants, and 6 semantic mutants.
  * **Stage 2 Pipeline & Orchestration:** PyMuPDF encrypted/image-only PDF rejection, compound-rule splitting, mocked flaky-JSON LLM retry, `ToolGateway` denial logging, sensitive column masking, bounded repair halting on repeated SQL hashes, LangGraph `PARTIALLY_COMPLETED` + crash-replay idempotency, cross-tenant `404` isolation, and SSE replay.
  * **Stage 3 Verification, Integrity, HITL & Memory:** Agent 5 blind reconstruction, missed-violation (`DISPUTED`) & disagreement (`REJECTED`) detection, bounded snapshot replan, canonical JSON edge cases (timezones, `-0.0`, high-precision `Decimal`, coerced-key collisions), `E2E-007` tamper detection (deletion, reordering, wrong Ed25519 key, odd-leaf Merkle roots), `E2E-006` HTTP `409` optimistic locking & scoped `ReviewerLesson` exemptions + revalidation, and **live 4-thread PostgreSQL concurrent genesis evidence sealing**.
* **10,000-PO `ASSAYBench` Standard Benchmark (`assaybench-p2p-v1`, `seed=42`, 4 starter deterministic controls `P2P-001`–`P2P-004`):**
  * **Generation time:** `2.234s` (`32,043` ground-truth entity evaluations, `173` planted `FAIL` cases).
  * **Execution & scoring time:** `0.177s`.
  * **Detection metrics:** `precision = 1.0`, `recall = 1.0`, `f1 = 1.0`, `decision_coverage = 1.0` (`tp = 173`, `fp = 0`, `fn = 0`, `tn = 31870`, `abstained = 0`).

### Known Limitations & Scope Boundaries
* **Mocked LLM transport in tests:** Provider retry, renamed-schema mapping, query repair, and LLM-assisted blind reconstruction paths were verified using deterministic and faulty mock transports; live external LLM API evaluation (`B0`–`B5` ablations) is scheduled for Stage 5 after Stage 4 completion.
* **Graph snapshot routing:** `run_audit_graph()` currently executes against registered DuckDB snapshots, while `execute_readonly_postgres()` and concurrent evidence sealing are verified directly against live PostgreSQL in integration tests.
* **Synthetic scope only:** `ASSAYBench` synthetic scores do not establish real-client production readiness; statutory/compliance controls require date-effective authoritative rules and qualified professional review.

---

## Repository Structure

```text
assay/
  .github/workflows/  # CI workflow: ruff, mypy, pytest, and gitleaks secret-scan
  backend/
    app/
      agents/         # Agents 1-5 (interpreter, ambiguity, mapper, designer, verifier) & query_repair
      api/            # FastAPI routers (policies, datasets, runs, findings, reviews, evidence) & RBAC/tenant deps
      compiler/       # Typed ControlIR, C1-C7 validator, SQLGlot compiler & AST guard
      config/         # Env settings, budget profiles, role permissions
      db/             # Dual-DB SQLAlchemy engines (application-db + transaction-readonly)
      models/         # 29 Application DB ORM models
      orchestration/  # LangGraph AuditState, StateGraph, idempotent checkpoints & events
      prompts/        # SHA-256 versioned prompt registry
      providers/      # Tiered ModelProviderAdapter & cost tracking
      schemas/        # Canonical domain enums
      services/       # Ingestion, data quality, reconciliation, budgets, evidence, integrity, memory
      tools/          # Server-enforced ToolGateway, schema profiling, read-only SQL & evidence fetchers
    migrations/       # Alembic environment & initial 29-table PostgreSQL migration
    tests/            # Unit, compiler fixture/mutation, API security, Stage 2-3 & live Postgres tests
  assaybench/         # 20-table P2P schema, seeded generator, isolated reference SQL & CLI
  frontend/           # React + TypeScript + Tailwind shell (full console planned in Stage 5)
  infrastructure/     # PostgreSQL read-only role initialization script
  docs/               # Architecture Decision Records (ADRs) & threat model
  docker-compose.yml  # Local application-db, transaction-db, redis, api, worker, frontend
```

## Documentation
* [ADR-001: Typed Control Intermediate Representation](docs/architecture/ADR-001-control-ir.md)
* [ADR-002: Key Architectural Decisions (ADR-002 to ADR-010)](docs/architecture/ADR-002-key-decisions.md)
* [V1 Threat Model & Trust Boundaries](docs/security/threat-model.md)
