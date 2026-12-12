# ADR-002: Key Architectural Decisions Summary (ADR-002 to ADR-010)

| ID | Decision | Alternative Rejected | Rationale |
| :--- | :--- | :--- | :--- |
| **ADR-002** | LangGraph stateful orchestration | Ad-hoc Python state machine | Built-in checkpointing, per-branch human interrupts (`H1`–`H8`), and crash recovery. |
| **ADR-003** | Modular monolith + background worker | Microservices per agent | Eliminates distributed RPC overhead while keeping strict module/DB boundaries. |
| **ADR-004** | SQL-first execution + AST guard | Arbitrary generated Python | `SQLGlot` AST inspection + PostgreSQL `SELECT`-only roles eliminate OS/sandbox surface in V1. |
| **ADR-005** | Independent blind verifier (2-stage) | Single-prompt self-critique | Withholding original SQL/conclusions prevents correlated confirmation bias. |
| **ADR-006** | Structured, scoped, expiring lessons | Vector-only RAG memory | Exact predicate + evidence + expiry prevents silent policy overrides (`Principle 4`). |
| **ADR-007** | Frozen transaction snapshots | Mutable live ERP DB | Guarantees bit-reproducible findings across executor, verifier, and re-runs. |
| **ADR-008** | Hash-chained evidence + signed checkpoints | Ordinary mutable DB logs | Detects tampering, reordering, and history rewrites against an external anchor. |
| **ADR-009** | Deterministic report counts + bounded prose | Free-form LLM narration | Prevents hallucinated totals/percentages (`Principle 5`). |
| **ADR-010** | Server-gated restricted tool gateway | Direct agent DB/tool access | Enforces server-derived `workspace_id`, budgets, and sanitization outside prompts. |
