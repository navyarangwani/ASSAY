# ASSAY — Autonomous Controls-Testing, Evidence Verification & Audit Governance

ASSAY compiles natural-language control policies into a typed Intermediate Representation (`ControlIR`), validates them deterministically, compiles safe read-only SQL queries, executes them against frozen transaction snapshots, challenges findings via an independent blind verifier, seals evidence in a tamper-evident hash chain, and maintains human-accountable audit governance.

> **Core Principle:** AI proposes; deterministic software validates; independent verification challenges; humans remain accountable.

## Current Stage Implemented
- **Stage 1 (Parts 1–4 / Phases 0–3):**
  - Project contracts, enums, threat model, and ADRs (`docs/`)
  - Dual-database isolation (`application-db` + enforced read-only `transaction-db`) and Alembic schema (`backend/`)
  - `ASSAYBench` core P2P schema, seeded coherent generator (`assaybench-p2p-v1`), isolated ground-truth reference queries, and evaluation CLI (`assaybench/`)
  - Typed `ControlIR`, `C1`–`C7` semantic validator, `SQLGlot` deterministic compiler & AST guard, read-only executor, count reconciliation, and semantic/mutation fixtures (`backend/app/compiler/`, `backend/tests/compiler/`)

## Repository Layout
```text
assay/
  backend/app/        # FastAPI modular monolith, schemas, models, compiler, tools, services
  backend/migrations/ # Alembic versioned migrations for Application DB
  backend/tests/      # Unit, compiler, semantic fixture, and mutation tests
  assaybench/         # Seeded P2P generator, isolated reference SQL, metrics & CLI
  frontend/           # React + TypeScript + Tailwind operations dashboard
  infrastructure/     # Postgres read-only initialization & deployment config
  docs/               # Architecture Decision Records & threat model
```
