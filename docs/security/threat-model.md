# ASSAY Threat Model (V1)

## Trust Boundaries
1. **Trusted System Boundary:** FastAPI gateway, server-derived auth/workspace context, `SQLGlot` AST guard, PostgreSQL RBAC roles, budget reservation engine, signing service.
2. **Untrusted Data Boundary:** Uploaded policy PDFs/text, transaction table cell values (e.g., invoice descriptions), schema metadata strings, external MCP client parameters.

## Threat Matrix
| Threat | Primary Prevention | Detection |
| :--- | :--- | :--- |
| Destructive SQL | `SQLGlot` single-`SELECT` AST guard + DB `SELECT`-only role | AST denial audit log |
| Prompt injection | Strict separation of instructions vs. untrusted data; server-enforced tools | Adversarial eval (`E2E-008`) |
| Data exfiltration | Field allowlists, pseudonymized IDs, population-aggregate result pattern | Redacted trace inspection |
| Cross-workspace leak | Server-derived `workspace_id` ownership verification on every query/route | Isolation tests (`E2E-009`) |
| False extraction | Exact substring quote verification (`C1`) + full-clause coverage report | Coverage audit |
| Silent logic bugs | Typed `ControlIR` + micro-fixtures + mutation tests + blind verifier | Mutation score & disagreement log |
| Duplicate findings | Stable idempotency key `run-id:control-version:test-attempt:execute` | Reconciliation invariants |
| Evidence tampering | Append-only chain (`h_i`, `H_i`) + external signed checkpoints | `GET /runs/{id}/integrity` |
| Unbounded loops / cost | Attempt caps, identical-SQL hash breaker, reservation budget protocol | Workflow & budget alerts |
| Memory poisoning | Exact pattern/predicate validation, expiry, human approval (`H7`) | Before/after safety eval |
