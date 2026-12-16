# GhostSpec AI

**Build What You Promise. Secure What You Build.**

GhostSpec AI is a Secure SDLC verification platform that connects software security requirements in SRS documentation to actual source-code implementation evidence, interactive traceability graphs, security gap detection, and downloadable audit reports.

---

## Problem Statement

Security requirements written in Software Requirements Specifications (SRS) often drift from what engineering teams actually implement in code. Traditional static scanners flag isolated syntax patterns without knowing *what security controls the system promised to enforce*, while manual compliance audits struggle to trace requirements across routes, authentication utilities, and test suites.

GhostSpec AI bridges this gap by verifying:
1. **What the project promises** in its security specification (`.txt`, `.md`, `.pdf`).
2. **What its architecture is expected to enforce** across 9 canonical security domains.
3. **What actually exists in source code** via read-only AST inspection and structural rule scanning.

---

## Key Features

- **Requirement Intelligence**: Extracts security requirements from TXT, Markdown, or PDF specifications using Gemini (`gemini-4-hydrogen` via the `@google/genai` Interactions API) with a deterministic rule-based fallback. Categorizes across Authentication, Authorization, Password Security, Data Encryption, Input Validation, Session Management, API Security, Sensitive Data Protection, and Logging & Monitoring.
- **Safe ZIP Ingestion & Static Code Analysis**: Path-traversal and zip-bomb protected archive extraction (`server/security/zipSafe.ts`), skipping `node_modules`, `.git`, `venv`, build artifacts, and binaries. Parses Python repositories with Python 3.11's built-in `ast` module (`analyzer/python_ast_analyzer.py`) without ever executing uploaded code, alongside TypeScript/JavaScript structural scanning and optional Semgrep CLI integration.
- **Requirement-to-Code Traceability Graph**: Builds a directed graph (`Requirement → Security Control → Source File → Code Evidence → Test Evidence`) rendered interactively with React Flow (`@xyflow/react`). Every requirement is classified as `IMPLEMENTED`, `PARTIAL`, `MISSING_EVIDENCE`, or `NEEDS_REVIEW`.
- **Confirmed vs. Hypothesis Gap Analysis**: Separates confirmed deterministic scanner findings (`CONFIRMED_SCANNER`) from AI-generated architectural hypotheses (`AI_HYPOTHESIS`), complete with affected file/line snippets, remediation steps, and validation tests.
- **Grounded AI Security Assistant**: Answers questions about why requirements are incomplete, what evidence was found, what needs to change, and how to test the fix—strictly grounded in stored SQLite project analysis context.
- **Audit Reports**: Exports complete PDF and JSON verification reports including scope, coverage metrics, traceability results, findings, remediations, and documented analysis limitations.

---

## Architecture Overview

```
┌──────────────────────┐       HTTPS / Bearer Auth       ┌─────────────────────────────────┐
│   React + Vite UI    │ ──────────────────────────────► │   Express API Server (server.ts)│
│  Tailwind + Recharts │                                 │   Auth (scrypt + HMAC tokens)   │
│  React Flow Graph    │ ◄────────────────────────────── │   Multer + Safe ZIP Extractor   │
└──────────────────────┘       JSON / PDF Stream         └───────────────┬─────────────────┘
                                                                         │
                                          ┌──────────────────────────────┴──────────────────────────────┐
                                          ▼                                                             ▼
                           ┌─────────────────────────────┐                              ┌─────────────────────────────┐
                           │   Analysis Pipeline         │                              │     SQLite Persistence      │
                           │  1. DocumentParserRegistry  │                              │  users, projects, documents │
                           │  2. RequirementExtractor    │─────────────────────────────►│  analysis_runs, findings    │
                           │  3. Python AST + TS/JS +    │                              │  requirements, code_evidence│
                           │     Semgrep Adapter         │                              │  traceability, audit_logs   │
                           │  4. ControlMapper (Strategy)│                              └─────────────────────────────┘
                           │  5. TraceabilityEngine      │
                           │  6. GapDetector & Risk      │
                           └──────────────┬──────────────┘
                                          │ (Optional, server-side only)
                                          ▼
                           ┌─────────────────────────────┐
                           │   Gemini Interactions API   │
                           │   (gemini-4-hydrogen)       │
                           │   + Deterministic Fallback  │
                           └─────────────────────────────┘
```

See [ARCHITECTURE.md](./ARCHITECTURE.md) for detailed module boundaries and design patterns.

---

## Technology Stack

- **Frontend**: React 19, TypeScript, Vite, Tailwind CSS v4, Recharts, React Flow (`@xyflow/react`), Lucide icons
- **Backend**: Node.js + Express (`server.ts`), TypeScript, Multer, AdmZip, PDFKit, `pdf-parse`, `better-sqlite3`
- **Code Analysis**: Python 3.11 `ast` subprocess (`analyzer/python_ast_analyzer.py`), TypeScript/JavaScript structural analyzer, optional Semgrep CLI adapter
- **AI Integration**: `@google/genai` Interactions API (`gemini-4-hydrogen`) with deterministic fallback

---

## Installation & Setup

### Prerequisites

- Node.js 20+ and npm
- Python 3.11+ (needed for the Python AST analyzer)
- Semgrep CLI (optional, adds extra rule-based scanning)

### Steps

1. **Clone the repository**:
   ```bash
   git clone https://github.com/Tanya-garg10/GhostSpec-AI-AI-Powered-Security-Requirement-to-Code-Verification.git
   cd GhostSpec-AI-AI-Powered-Security-Requirement-to-Code-Verification
   ```
2. **Install dependencies**:
   ```bash
   npm install
   ```
3. **Configure environment variables** (optional; the deterministic fallback works without any key):
   ```bash
   # macOS / Linux
   cp .env.example .env
   # Windows (PowerShell)
   Copy-Item .env.example .env
   ```
   | Variable | Required | Purpose |
   | :--- | :--- | :--- |
   | `GEMINI_API_KEY` | No | Enables Gemini-assisted requirement parsing, hypotheses, and Q&A |
   | `SESSION_SECRET` | No | Signs bearer tokens. If unset, an ephemeral secret is generated on each boot, so logins reset on restart |
   | `APP_URL` | No | Public URL of the hosted app |
4. **Start the application** (port `3000`):
   ```bash
   npm run dev
   ```
   Open http://localhost:3000. On first startup, GhostSpec AI automatically seeds the **FinVault Payment Gateway API** demo project by running the real analysis pipeline on `demo/sample_srs.txt` and the sample Python repository.

### Available Scripts

| Command | Description |
| :--- | :--- |
| `npm run dev` / `npm start` | Start the Express server with the Vite frontend |
| `npm run build` | Build the frontend with Vite |
| `npm run lint` | Type-check with `tsc --noEmit` |
| `npm test` | Run the test suite |
| `npm run benchmark` | Run the reproducible benchmark |

---

## Project Structure

```
├── analyzer/          Python AST analyzer (never executes uploaded code)
├── demo/              Sample SRS used for the seeded demo project
├── scripts/           Benchmark script
├── server/
│   ├── db/            SQLite setup
│   ├── demo/          Demo project seeding
│   ├── routes/        REST API routes
│   ├── security/      Auth and safe ZIP extraction
│   └── services/      Analysis pipeline, extractors, mappers, report generator
├── src/               React frontend (components, API client)
├── tests/             Unit, security, and integration tests
└── server.ts          Express entry point
```

---

## API Documentation

| Method | Endpoint | Auth | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Public | Server health and AI configuration status |
| `POST` | `/api/auth/register` | Public | Create engineering user account (`scrypt` hash) |
| `POST` | `/api/auth/login` | Public | Authenticate and receive bearer token |
| `GET` | `/api/dashboard` | Optional | Aggregated SQLite KPIs, severity counts, recent scans |
| `GET` | `/api/projects` | Optional | List accessible user projects and demo project |
| `POST` | `/api/projects` | Bearer | Create a new verification project |
| `GET` | `/api/projects/:id` | Owner/Demo | Full project details, requirements, evidence, findings, graph |
| `POST` | `/api/projects/:id/analyze` | Owner | Multipart upload (`srsFile`, `sourceZip`) and run analysis |
| `GET` | `/api/projects/:id/report?format=pdf\|json` | Owner/Demo | Download PDF or JSON security verification report |
| `POST` | `/api/projects/:id/assistant` | Owner/Demo | Grounded security Q&A for the project |

---

## Testing & Reproducible Benchmark

Run the full unit, security, traceability, and HTTP integration test suite:
```bash
npm test
```

Run the reproducible benchmark script against the sample specification and Python repository:
```bash
npm run benchmark
```

---

## Security Controls & Honest Limitations

### Implemented Application Safeguards
- Passwords hashed with `crypto.scryptSync` + 16-byte random salt and verified with `crypto.timingSafeEqual`.
- Bearer tokens signed with HMAC-SHA256 (`process.env.SESSION_SECRET` or ephemeral boot secret) and held in client React memory (never `localStorage`).
- Parameterized SQLite statements across all queries.
- ZIP uploads validated for `.zip` extension, `PK` magic bytes, 25 MB compressed / 60 MB uncompressed limits, 1,500 file cap, symlink skipping, and strict `path.resolve` + trailing separator traversal confinement.
- Uploaded source code is **never executed** (`ast.parse` only).

### Limitations & AI Disclosure
- **Static Scope**: Static AST inspection cannot verify runtime environment variables, TLS termination at load balancers, WAF policies, or external IAM configurations. Requirements depending on runtime/operational controls are surfaced as `NEEDS_REVIEW`.
- **Semgrep Availability**: If the `semgrep` binary is absent from the runtime container, GhostSpec AI transparently reports that scanning relied on the built-in Python 3.11 AST analyzer and TS/JS structural rules.
- **AI Usage**: When `GEMINI_API_KEY` is configured, GhostSpec AI calls `gemini-4-hydrogen` server-side for requirement extraction, optional architectural hypotheses (explicitly labeled `AI_HYPOTHESIS`), and grounded Q&A. No LLM output is ever permitted to fabricate file paths, line numbers, or mark unverified requirements as `IMPLEMENTED`.
