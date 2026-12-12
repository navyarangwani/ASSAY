# ASSAY — Autonomous Controls-Testing, Evidence Verification & Audit Governance

[![CI](https://img.shields.io/badge/CI-ruff%20%7C%20mypy%20%7C%20pytest-blue)](#verification--measured-results)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776AB)](pyproject.toml)
[![Build Status](https://img.shields.io/badge/stage-2%20of%205%20complete-brightgreen)](#implementation-roadmap)

**ASSAY** is an experimental, open, and reproducible **policy-to-test compilation and execution platform** for procure-to-pay (P2P) internal controls. Instead of asking an LLM to emit unvalidated SQL or act as an opaque auditor, ASSAY compiles natural-language control policies into a typed Intermediate Representation (`ControlIR`), validates semantics across deterministic gates (`C1`–`C7`), compiles AST-guarded read-only SQL, executes tests across full transaction populations, and enforces human-in-the-loop accountability.

> **Core Engineering Principle:** AI proposes; deterministic software validates; independent verification challenges; humans remain accountable.

---

## Why ASSAY (Architecture Thesis)

| Design Choice | Rejected Alternative | Why ASSAY Takes This Approach |
| :--- | :--- | :--- |
| **Typed `ControlIR`** | Direct LLM Policy-to-SQL | Makes policy semantics inspectable, type-checked, and testable against micro-fixtures before any query runs ([ADR-001](docs/architecture/ADR-001-control-ir.md)). |
| **3-Store Isolation** | Shared R/W database | Separates the controlled-write Application DB, an enforced `SELECT`-only Transaction DB (`assay_ro`), and an isolated Evaluation Label Store never exposed to agents. |
| **SQLGlot AST Guard** | Keyword regex filters | Parses SQL into an AST and allows strictly one `SELECT` with read-only CTEs over allowlisted tables and functions—backed by PostgreSQL `default_transaction_read_only = on`. |
| **Abstention Preservation** | Silent `PASS`/`FAIL` guesses | Missing or incomplete evidence yields `UNKNOWN` (never `PASS`), and `ASSAYBench` scores `decision_coverage` separately from recall to prevent abstention gaming. |
| **LangGraph Checkpoints** | Ad-hoc retry loops | Per-control branching lets ambiguous rules pause at human checkpoint `H1` while independent controls complete; idempotent keys prevent duplicate execution on crash replay. |

---

## System Architecture

```mermaid
flowchart LR
    UI["Client / Operations UI"] --> API["FastAPI Gateway (/api/v1)"]
    API --> LG["LangGraph Orchestrator (AuditState)"]

    subgraph Reasoning["Reasoning & Compilation Pipeline (Implemented)"]
        ING["PDF / Text Ingestion (PyMuPDF)"] --> A1["Agent 1: Policy Interpreter"]
        A1 --> IR["Typed ControlIR + Gates C1-C7"]
        IR --> A2["Agent 2: Ambiguity Detector"]
        A2 -->|Ambiguous| H1["Checkpoint H1 (Human Clarification)"]
        A2 -->|Clear| A3["Agent 3: Schema Mapper"]
        A3 --> A4["Agent 4: Test Designer"]
        A4 --> COMP["Deterministic SQL Compiler / Bounded Repair"]
        COMP --> AST["SQLGlot AST Guard + Reconciliation"]
    end

    LG --> Reasoning
    AST --> GW["Restricted Tool Gateway"]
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
| **Stage 3** | Agent 5 Blind Adversarial Verifier, Tamper-Evident Evidence Hash Chain + Signed Checkpoints, HITL Review Queue (`H1`–`H8`, HTTP `409` locking), Scoped Expiring Reviewer Memory (`Phases 8–10`) | **Planned** | — |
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
* **Pagination Without Population Truncation ([`sql_tool.py`](backend/app/tools/sql_tool.py)):** `ExecutionResult` computes `counts_summary` over the full eligible population before slicing detail rows (`max_rows`, `offset`, `truncated`).
* **Server-Gated Tooling & Data Quality ([`gateway.py`](backend/app/tools/gateway.py), [`schema_tool.py`](backend/app/tools/schema_tool.py), [`data_quality.py`](backend/app/services/data_quality.py)):** Agents invoke allowlisted tools through `ToolGateway` (logging every `ToolCall` and injecting server-derived `workspace_id`), mask sensitive columns (`bank_account_id`, `gstin`, etc.) during profiling, and run 11 pre-flight data quality checks before execution.

### 3. Bounded Repair, Budgets & LangGraph Orchestration
* **Self-Repair & Budget Reservation ([`query_repair.py`](backend/app/agents/query_repair.py), [`budget_tracker.py`](backend/app/services/budget_tracker.py)):** Reserves cost/call quotas prior to LLM calls, maps failures to 10 typed `ExecutionErrorCode`s, halts immediately on `PERMISSION_DENIED` security violations or repeated identical SQL hashes, and reconciles `Eligible = PASS + FAIL + UNKNOWN + EXEMPT + NOT_TESTED`.
* **Stateful Orchestration ([`graph.py`](backend/app/orchestration/graph.py), [`checkpoints.py`](backend/app/orchestration/checkpoints.py)):** `AuditState` stores lightweight references only. Idempotency keys (`{run_id}:{control_id}:{control_version}:{attempt}:{stage}`) prevent duplicate execution on crash replay, and monotonic `WorkflowEvent`s support reconnectable SSE streams.

### 4. `ASSAYBench` Synthetic Benchmark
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

---

## Verification & Measured Results

All checks below were executed on the current repository state:

* **Static Analysis:** `ruff format --check` (`51 files already formatted`), `ruff check` (`0` errors), `mypy` (`Success: no issues found in 39 source files`).
* **Automated Test Suite (`pytest -v`):** **`37 / 37` passed** in `13.58s` (0 skipped, 0 warnings), covering:
  * Live Docker Compose PostgreSQL dual-DB migration (`30` tables including `alembic_version`), `assay_ro` write denial (`INSERT`/`UPDATE`/`DELETE`/`CREATE`), real `/api/v1/health`, and PostgreSQL `ControlIR` execution.
  * `ControlIR` `C1`–`C7` gate validation, `SQLGlot` attack rejection, 9 `P2P-001` micro-fixtures, `po_amendments` point-in-time logic, metamorphic invariants, and 6 semantic mutants.
  * PyMuPDF encrypted/image-only PDF rejection, compound-rule splitting, mocked flaky-JSON LLM retry, `ToolGateway` denial logging, sensitive column masking, bounded repair halting on repeated SQL hashes, LangGraph `PARTIALLY_COMPLETED` + crash-replay idempotency, cross-tenant `404` isolation, and SSE replay.
* **10,000-PO `ASSAYBench` Standard Benchmark (`assaybench-p2p-v1`, `seed=42`, 4 starter deterministic controls `P2P-001`–`P2P-004`):**
  * **Generation time:** `2.234s` (`32,043` ground-truth entity evaluations, `173` planted `FAIL` cases).
  * **Execution & scoring time:** `0.177s`.
  * **Detection metrics:** `precision = 1.0`, `recall = 1.0`, `f1 = 1.0`, `decision_coverage = 1.0` (`tp = 173`, `fp = 0`, `fn = 0`, `tn = 31870`, `abstained = 0`).

### Known Limitations & Scope Boundaries
* **Mocked LLM transport in tests:** Provider retry, renamed-schema mapping, and query repair paths were verified using deterministic and faulty mock transports; live external LLM API evaluation (`B0`–`B5` ablations) is scheduled for Stage 5 after Stage 3–4 completion.
* **Graph snapshot routing:** `run_audit_graph()` currently executes against registered DuckDB snapshots, while `execute_readonly_postgres()` is verified directly against live PostgreSQL in integration tests.
* **Synthetic scope only:** `ASSAYBench` synthetic scores do not establish real-client production readiness; statutory/compliance controls require date-effective authoritative rules and qualified professional review.

---

## Repository Structure

```text
assay/
  backend/
    app/
      agents/         # Agents 1-4 (interpreter, ambiguity, mapper, designer) & query_repair
      api/            # FastAPI routers (policies, datasets, runs) & RBAC/tenant deps
      compiler/       # Typed ControlIR, C1-C7 validator, SQLGlot compiler & AST guard
      config/         # Env settings, budget profiles, role permissions
      db/             # Dual-DB SQLAlchemy engines (application-db + transaction-readonly)
      models/         # 29 Application DB ORM models
      orchestration/  # LangGraph AuditState, StateGraph, idempotent checkpoints & events
      prompts/        # SHA-256 versioned prompt registry
      providers/      # Tiered ModelProviderAdapter & cost tracking
      schemas/        # Canonical domain enums
      services/       # PyMuPDF ingestion, 11-check data quality, reconciliation, budgets
      tools/          # Server-enforced ToolGateway, schema profiling, read-only SQL executor
    migrations/       # Alembic environment & initial 29-table PostgreSQL migration
    tests/            # Unit, compiler fixture/mutation, API security & live Postgres tests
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
