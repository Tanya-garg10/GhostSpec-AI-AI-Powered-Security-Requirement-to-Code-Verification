# GhostSpec AI — Architecture Documentation

## 1. Design Principles

GhostSpec AI separates API transport, security controls, static code analysis, traceability graph construction, and report generation into modular services under `server/` and `analyzer/`:

- **No Execution of Untrusted Code**: Uploaded repositories are parsed statically using Python's built-in `ast.parse()` (`analyzer/python_ast_analyzer.py`) and TypeScript/JavaScript structural scanners (`server/services/repositoryAnalyzer.ts`).
- **Evidence-First Classification**: A requirement is only marked `IMPLEMENTED` when AST symbols and positive security signals exist without contradicting high/critical static vulnerabilities.
- **Separation of Confirmed Findings vs. Hypotheses**: Static AST/scanner findings are tagged `CONFIRMED_SCANNER`; optional Gemini-generated architectural observations are tagged `AI_HYPOTHESIS`.

---

## 2. Design Patterns Applied

| Pattern | Implementation | Location |
| :--- | :--- | :--- |
| **Adapter Pattern** | Unified `DocumentParserAdapter` (`TxtDocumentParser`, `PdfDocumentParser`) and `ScannerAdapter` (`SemgrepCliAdapter`, `TsJsStaticRuleScanner`) | `server/services/documentParser.ts`, `server/services/semgrepScanner.ts` |
| **Strategy Pattern** | `ControlAnalysisStrategy` per security category evaluating domain-specific AST signals and runtime review hints | `server/services/controlMapper.ts` |
| **Observer Pattern** | `AnalysisObserver` (`EventEmitter`) emitting stage events (`PARSING`, `ANALYZING`, `MAPPING`, `COMPLETED`, `FAILED`) | `server/services/analysisPipeline.ts` |
| **Pipeline Pattern** | End-to-end `runAnalysisPipeline` orchestrating extraction, scanning, mapping, graph construction, gap detection, and SQLite persistence | `server/services/analysisPipeline.ts` |

---

## 3. Database Schema (SQLite)

Persisted in `data/ghostspec.db` using `better-sqlite3` with foreign keys and WAL mode enabled:

- `users`: Account identities and `scrypt` password hashes.
- `projects`: Workspace metadata, target languages, and `is_demo` flag.
- `documents`: Uploaded SRS files and ZIP archive SHA-256 checksums.
- `analysis_runs`: Execution telemetry, coverage score, limitations, and status counts.
- `requirements`: Extracted requirements with category, priority, verification criteria, status, and rationale.
- `code_evidence`: AST symbols, file paths, line ranges, snippets, and evidence type (`IMPLEMENTATION`, `PARTIAL_CONTROL`, `TEST_EVIDENCE`).
- `security_findings`: Confirmed findings and AI hypotheses with severity, rule ID, remediation, and validation tests.
- `traceability_relationships`: Directed graph edges connecting `REQUIREMENT -> CONTROL -> FILE -> EVIDENCE -> TEST`.
- `audit_logs`: Security audit trail for registrations, logins, project creation, and analysis runs.
