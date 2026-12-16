#!/usr/bin/env python3
"""
GhostSpec AI - Safe Python AST Security Analyzer
Uses Python's built-in `ast` module strictly in static read-only parse mode.
Never executes, imports, or evaluates uploaded source code.
"""

import ast
import json
import os
import re
import sys
from typing import Any, Dict, List


SECRET_VAR_PATTERNS = re.compile(
    r"(secret|api_key|apikey|token|password|passwd|pwd|private_key|jwt_secret|auth_key)",
    re.IGNORECASE,
)

PLACEHOLDER_SECRETS = {"", "changeme", "placeholder", "example", "test", "none", "null", "xxx"}


def get_call_name(node: ast.Call) -> str:
    func = node.func
    parts: List[str] = []
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    if isinstance(func, ast.Name):
        parts.append(func.id)
    return ".".join(reversed(parts))


def get_decorator_name(dec: ast.expr) -> str:
    if isinstance(dec, ast.Call):
        return get_call_name(dec)
    if isinstance(dec, ast.Attribute):
        parts = []
        cur: Any = dec
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    if isinstance(dec, ast.Name):
        return dec.id
    return "decorator"


def extract_snippet(lines: List[str], start: int, end: int, max_lines: int = 16) -> str:
    s = max(1, start)
    e = min(len(lines), end, s + max_lines - 1)
    return "\n".join(lines[s - 1 : e])


def classify_symbol(name: str, decorators: List[str], calls: List[str], src_slice: str, is_test: bool) -> Dict[str, Any]:
    combined = f"{name} {' '.join(decorators)} {' '.join(calls)} {src_slice}".lower()
    categories: List[str] = []
    signals: List[str] = []

    if is_test or name.startswith("test_"):
        signals.append("test_assertion")

    # Password Security
    if any(k in combined for k in ["bcrypt", "argon2", "pbkdf2", "scrypt", "generate_password_hash", "check_password_hash", "hash_password", "verify_password"]):
        categories.append("Password Security")
        signals.append("strong_password_kdf")
    elif any(k in combined for k in ["md5", "sha1", "password"]):
        if "password" in combined:
            categories.append("Password Security")
            signals.append("password_handling")

    # Authentication
    if any(k in combined for k in ["login", "authenticate", "jwt", "oauth", "verify_token", "create_access_token", "bearer", "hmac.compare_digest"]):
        categories.append("Authentication")
        signals.append("auth_token_or_login")

    # Authorization
    if any(k in combined for k in ["role", "permission", "require_role", "is_admin", "authorize", "rbac", "forbidden", "403", "current_user", "owner_id"]):
        categories.append("Authorization")
        signals.append("authorization_check")

    # Input Validation
    if any(k in combined for k in ["basemodel", "validator", "field(", "sanitize", "validate", "pydantic", "re.match", "re.fullmatch", "isinstance"]):
        categories.append("Input Validation")
        signals.append("input_validation_schema")

    # Data Encryption
    if any(k in combined for k in ["fernet", "aes", "encrypt", "decrypt", "ssl", "tls", "cryptography", "cipher"]):
        categories.append("Data Encryption")
        signals.append("encryption_primitive")

    # Session Management
    if any(k in combined for k in ["httponly", "samesite", "session", "logout", "revoke", "expire", "max_age", "set_cookie"]):
        categories.append("Session Management")
        signals.append("session_cookie_control")

    # API Security
    if any(k in combined for k in ["ratelimit", "rate_limit", "limiter", "cors", "csrf", "api_key", "fastapi", "router.", "app.post", "app.get", "app.put", "app.delete"]):
        categories.append("API Security")
        signals.append("api_endpoint_or_guard")

    # Sensitive Data Protection
    if any(k in combined for k in ["redact", "mask", "os.environ", "getenv", "secrets.", "pii"]):
        categories.append("Sensitive Data Protection")
        signals.append("secret_or_pii_protection")

    # Logging & Monitoring
    if any(k in combined for k in ["logger.", "logging.", "audit_log", "audit", "log_event"]):
        categories.append("Logging and Monitoring")
        signals.append("structured_audit_logging")

    # Deduplicate preserving order
    categories = list(dict.fromkeys(categories))
    signals = list(dict.fromkeys(signals))
    return {"categories": categories, "signals": signals}


def analyze_python_file(rel_path: str, abs_path: str) -> Dict[str, Any]:
    with open(abs_path, "r", encoding="utf-8", errors="replace") as f:
        source = f.read()

    lines = source.splitlines()
    is_test = os.path.basename(rel_path).startswith("test_") or os.path.basename(rel_path).endswith("_test.py") or "/tests/" in f"/{rel_path}"

    symbols: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []

    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        findings.append({
            "rule_id": "AST-SYNTAX-ERR",
            "scanner": "python-ast",
            "category": "Input Validation",
            "severity": "LOW",
            "file_path": rel_path,
            "line_start": exc.lineno or 1,
            "line_end": exc.lineno or 1,
            "snippet": extract_snippet(lines, exc.lineno or 1, (exc.lineno or 1) + 2),
            "message": f"Python syntax error prevented full AST parsing: {exc.msg}",
            "remediation": "Fix the syntax error so static analysis can inspect all branches.",
            "validation_test": f"Run `python3 -m py_compile {rel_path}`.",
            "confidence": "HIGH",
        })
        return {"symbols": symbols, "findings": findings}

    # Walk module-level and function/class nodes
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = node.lineno
            end = getattr(node, "end_lineno", start)
            decorators = [get_decorator_name(d) for d in node.decorator_list]
            calls: List[str] = []
            for inner in ast.walk(node):
                if isinstance(inner, ast.Call):
                    cname = get_call_name(inner)
                    if cname:
                        calls.append(cname)

            src_slice = extract_snippet(lines, start, end, max_lines=30)
            cls = classify_symbol(node.name, decorators, calls, src_slice, is_test)

            is_route = any(
                d.endswith((".get", ".post", ".put", ".delete", ".patch")) or "route" in d.lower()
                for d in decorators
            )
            kind = "test" if (is_test and node.name.startswith("test_")) else ("route" if is_route else ("async_function" if isinstance(node, ast.AsyncFunctionDef) else "function"))

            symbols.append({
                "name": node.name,
                "kind": kind,
                "file_path": rel_path,
                "line_start": start,
                "line_end": end,
                "decorators": decorators,
                "calls": list(dict.fromkeys(calls)),
                "snippet": extract_snippet(lines, start, end, max_lines=14),
                "categories": cls["categories"],
                "signals": cls["signals"],
            })

            # Check for unprotected state-changing routes (Authorization gap candidate)
            if is_route and not is_test:
                route_path_str = ""
                for d in node.decorator_list:
                    if isinstance(d, ast.Call) and d.args and isinstance(d.args[0], ast.Constant) and isinstance(d.args[0].value, str):
                        route_path_str = d.args[0].value.lower()
                is_admin_or_sensitive = any(tok in (route_path_str + " " + node.name.lower()) for tok in ["admin", "users", "delete", "role", "export", "secret", "billing"])
                has_auth_guard = any(
                    tok in src_slice.lower() or tok in " ".join(decorators).lower()
                    for tok in ["depends(", "current_user", "require_role", "login_required", "verify_token", "authorize", "permission", "403", "401"]
                )
                if is_admin_or_sensitive and not has_auth_guard:
                    findings.append({
                        "rule_id": "PY-AST-AUTHZ-001",
                        "scanner": "python-ast",
                        "category": "Authorization",
                        "severity": "HIGH",
                        "file_path": rel_path,
                        "line_start": start,
                        "line_end": min(end, start + 10),
                        "snippet": extract_snippet(lines, start, end, max_lines=10),
                        "message": f"Sensitive route handler `{node.name}` ({route_path_str or 'endpoint'}) does not show an authentication or role authorization dependency.",
                        "remediation": "Enforce server-side authentication and explicit role/ownership authorization checks (e.g., `Depends(require_role('admin'))`) before executing privileged logic.",
                        "validation_test": f"Send an unauthenticated and a low-privilege user request to `{route_path_str or node.name}` and assert HTTP 401/403.",
                        "confidence": "HIGH",
                    })

        elif isinstance(node, ast.ClassDef):
            start = node.lineno
            end = getattr(node, "end_lineno", start)
            bases = [get_decorator_name(b) for b in node.bases]
            src_slice = extract_snippet(lines, start, end, max_lines=20)
            cls = classify_symbol(node.name, bases, [], src_slice, is_test)
            if cls["categories"]:
                symbols.append({
                    "name": node.name,
                    "kind": "class",
                    "file_path": rel_path,
                    "line_start": start,
                    "line_end": end,
                    "decorators": bases,
                    "calls": [],
                    "snippet": extract_snippet(lines, start, end, max_lines=12),
                    "categories": cls["categories"],
                    "signals": cls["signals"],
                })

        # Hardcoded secret literals
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and SECRET_VAR_PATTERNS.search(target.id):
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        val = node.value.value.strip()
                        if len(val) >= 6 and val.lower() not in PLACEHOLDER_SECRETS and not is_test:
                            findings.append({
                                "rule_id": "PY-AST-SEC-001",
                                "scanner": "python-ast",
                                "category": "Sensitive Data Protection",
                                "severity": "CRITICAL",
                                "file_path": rel_path,
                                "line_start": node.lineno,
                                "line_end": getattr(node, "end_lineno", node.lineno),
                                "snippet": extract_snippet(lines, node.lineno, node.lineno + 1),
                                "message": f"Hardcoded credential or secret literal assigned to `{target.id}`.",
                                "remediation": f"Move `{target.id}` into environment configuration (`os.environ['{target.id.upper()}']`) and rotate the exposed credential.",
                                "validation_test": f"Verify `{target.id}` is loaded from `os.environ` and no string literal remains in `{rel_path}`.",
                                "confidence": "HIGH",
                            })

        # Insecure calls: weak password hashing, SQL injection, eval/exec, shell=True
        elif isinstance(node, ast.Call):
            cname = get_call_name(node)
            lower_cname = cname.lower()

            # Weak hash (MD5 / SHA1)
            if lower_cname in {"hashlib.md5", "hashlib.sha1", "md5", "sha1"} and not is_test:
                line_text = lines[node.lineno - 1] if node.lineno <= len(lines) else ""
                is_pwd_context = any(k in line_text.lower() or k in rel_path.lower() for k in ["pass", "pwd", "auth", "user", "login"])
                findings.append({
                    "rule_id": "PY-AST-CRYPTO-001",
                    "scanner": "python-ast",
                    "category": "Password Security" if is_pwd_context else "Data Encryption",
                    "severity": "HIGH" if is_pwd_context else "MEDIUM",
                    "file_path": rel_path,
                    "line_start": node.lineno,
                    "line_end": getattr(node, "end_lineno", node.lineno),
                    "snippet": extract_snippet(lines, max(1, node.lineno - 1), node.lineno + 2),
                    "message": f"Weak cryptographic hash `{cname}` detected; unsuitable for password storage or integrity verification.",
                    "remediation": "Replace MD5/SHA-1 with a salted memory-hard password KDF (`bcrypt`, `argon2-cffi`, or `hashlib.scrypt`) for passwords, or SHA-256/HMAC for integrity checks.",
                    "validation_test": "Assert stored password hashes start with `$2b$` or `$argon2` and verify salt uniqueness across identical passwords.",
                    "confidence": "HIGH",
                })

            # SQL Injection via f-string / % / + inside .execute(...)
            if lower_cname.endswith(".execute") or lower_cname == "execute":
                if node.args:
                    arg0 = node.args[0]
                    is_unsafe_sql = isinstance(arg0, ast.JoinedStr) or (
                        isinstance(arg0, ast.BinOp) and isinstance(arg0.op, (ast.Add, ast.Mod))
                    ) or (
                        isinstance(arg0, ast.Call) and get_call_name(arg0).endswith(".format")
                    )
                    if is_unsafe_sql and not is_test:
                        findings.append({
                            "rule_id": "PY-AST-SQLI-001",
                            "scanner": "python-ast",
                            "category": "Input Validation",
                            "severity": "CRITICAL",
                            "file_path": rel_path,
                            "line_start": node.lineno,
                            "line_end": getattr(node, "end_lineno", node.lineno),
                            "snippet": extract_snippet(lines, max(1, node.lineno - 1), node.lineno + 2),
                            "message": "Dynamic string interpolation or concatenation passed directly to SQL `execute()`.",
                            "remediation": "Use parameterized SQL queries with bind placeholders (e.g., `cursor.execute('SELECT ... WHERE id = ?', (user_id,))`).",
                            "validation_test": "Pass `' OR '1'='1` as input and verify query returns zero unauthorized rows.",
                            "confidence": "HIGH",
                        })

            # Dangerous eval / exec / yaml.load / pickle.loads
            if lower_cname in {"eval", "exec", "pickle.loads", "yaml.load"} and not is_test:
                findings.append({
                    "rule_id": "PY-AST-EXEC-001",
                    "scanner": "python-ast",
                    "category": "Input Validation",
                    "severity": "HIGH",
                    "file_path": rel_path,
                    "line_start": node.lineno,
                    "line_end": getattr(node, "end_lineno", node.lineno),
                    "snippet": extract_snippet(lines, max(1, node.lineno - 1), node.lineno + 1),
                    "message": f"Unsafe dynamic code or deserialization sink `{cname}` detected.",
                    "remediation": "Avoid `eval`/`exec`/`pickle` on untrusted data; use `json.loads` or `yaml.safe_load` instead.",
                    "validation_test": "Verify untrusted payloads cannot invoke arbitrary Python constructors or expressions.",
                    "confidence": "HIGH",
                })

            # JWT decode with verify_signature=False
            if lower_cname.endswith("jwt.decode"):
                for kw in node.keywords:
                    if kw.arg == "options" and isinstance(kw.value, ast.Dict):
                        for k, v in zip(kw.value.keys, kw.value.values):
                            if isinstance(k, ast.Constant) and k.value == "verify_signature" and isinstance(v, ast.Constant) and v.value is False:
                                findings.append({
                                    "rule_id": "PY-AST-JWT-001",
                                    "scanner": "python-ast",
                                    "category": "Authentication",
                                    "severity": "CRITICAL",
                                    "file_path": rel_path,
                                    "line_start": node.lineno,
                                    "line_end": getattr(node, "end_lineno", node.lineno),
                                    "snippet": extract_snippet(lines, node.lineno, node.lineno + 2),
                                    "message": "JWT signature verification is explicitly disabled (`verify_signature: False`).",
                                    "remediation": "Enable cryptographic signature verification with an explicit algorithm allowlist (`algorithms=['HS256']`).",
                                    "validation_test": "Submit a forged JWT with `alg: none` or tampered claims and assert rejection with HTTP 401.",
                                    "confidence": "HIGH",
                                })

    return {"symbols": symbols, "findings": findings}


def main() -> None:
    if len(sys.argv) < 2:
        print(json.dumps({"error": "Usage: python_ast_analyzer.py <workspace_dir>"}))
        sys.exit(1)

    workspace_dir = os.path.abspath(sys.argv[1])
    if not os.path.isdir(workspace_dir):
        print(json.dumps({"error": "Workspace directory does not exist"}))
        sys.exit(1)

    all_symbols: List[Dict[str, Any]] = []
    all_findings: List[Dict[str, Any]] = []
    analyzed_files: List[str] = []

    for root, dirs, files in os.walk(workspace_dir):
        dirs[:] = [d for d in dirs if d not in {"node_modules", ".git", "venv", ".venv", "__pycache__", "dist", "build"}]
        for fname in sorted(files):
            if fname.endswith(".py"):
                abs_path = os.path.join(root, fname)
                rel_path = os.path.relpath(abs_path, workspace_dir).replace(os.sep, "/")
                analyzed_files.append(rel_path)
                result = analyze_python_file(rel_path, abs_path)
                all_symbols.extend(result["symbols"])
                all_findings.extend(result["findings"])

    print(json.dumps({
        "analyzed_files": analyzed_files,
        "symbols": all_symbols,
        "findings": all_findings,
    }))


if __name__ == "__main__":
    main()
