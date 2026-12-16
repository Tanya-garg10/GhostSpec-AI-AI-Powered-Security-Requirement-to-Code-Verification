import AdmZip from 'adm-zip';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import type Database from 'better-sqlite3';
import { hashPassword } from '../security/auth.ts';
import { runAnalysisPipeline } from '../services/analysisPipeline.ts';

export const DEMO_PROJECT_ID = 'proj_demo_finvault';
export const DEMO_DRIFT_PROJECT_ID = 'proj_demo_finvault_drift';
export const DEMO_USER_ID = 'usr_demo_architect';
export const DEMO_USER_EMAIL = 'demo@ghostspec.dev';

export function buildDemoSourceZipBuffer(): Buffer {
  const zip = new AdmZip();

  const files: Record<string, string> = {
    'app/config.py': `import os

APP_NAME = "FinVault Payment Gateway"
DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///finvault.db")
JWT_SECRET = os.environ.get("JWT_SECRET", "")
# Intentional demo finding: hardcoded credential literal
STRIPE_API_SECRET = "sk_live_demo_9988776655443322"
`,

    'app/auth/passwords.py': `import bcrypt


def hash_password(plain_password: str) -> str:
    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(plain_password.encode("utf-8"), salt)
    return hashed.decode("utf-8")


def verify_password(plain_password: str, stored_hash: str) -> bool:
    return bcrypt.checkpw(plain_password.encode("utf-8"), stored_hash.encode("utf-8"))
`,

    'app/auth/tokens.py': `import hmac
import jwt
import os
from datetime import datetime, timedelta, timezone


def create_access_token(user_id: str, role: str) -> str:
    secret = os.environ.get("JWT_SECRET", "ephemeral-dev-only")
    payload = {
        "sub": user_id,
        "role": role,
        "exp": datetime.now(timezone.utc) + timedelta(minutes=30),
    }
    return jwt.encode(payload, secret, algorithm="HS256")


def verify_token(token: str) -> dict:
    secret = os.environ.get("JWT_SECRET", "ephemeral-dev-only")
    return jwt.decode(token, secret, algorithms=["HS256"])


def verify_webhook_signature(expected_sig: str, provided_sig: str) -> bool:
    return hmac.compare_digest(expected_sig, provided_sig)
`,

    'app/routes/users.py': `from fastapi import APIRouter, Depends, HTTPException
from app.auth.tokens import verify_token

router = APIRouter()


def get_current_user(token: str) -> dict:
    claims = verify_token(token)
    if not claims or "sub" not in claims:
        raise HTTPException(status_code=401, detail="Unauthorized")
    return claims


@router.get("/users/me")
def get_profile(current_user: dict = Depends(get_current_user)):
    return {"user_id": current_user["sub"], "role": current_user["role"]}


# Intentional demo authorization gap: admin route lacks Depends(require_role("admin"))
@router.delete("/admin/users/{user_id}")
def delete_user_account(user_id: str):
    return {"deleted": user_id, "status": "removed"}
`,

    'app/routes/payments.py': `import sqlite3
from fastapi import APIRouter
from pydantic import BaseModel, Field

router = APIRouter()


class PaymentRequest(BaseModel):
    account_id: str = Field(min_length=4, max_length=64)
    amount_cents: int = Field(gt=0, le=10000000)
    currency: str = Field(pattern="^[A-Z]{3}$")


@router.post("/payments/transfer")
def create_payment(payload: PaymentRequest):
    return {"accepted": True, "account_id": payload.account_id, "amount": payload.amount_cents}


# Intentional demo SQL injection gap: f-string passed directly to cursor.execute
@router.get("/payments/search")
def search_transactions(merchant_query: str):
    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    cursor.execute(f"SELECT id, amount FROM transactions WHERE merchant = '{merchant_query}'")
    return {"results": cursor.fetchall()}
`,

    'app/audit.py': `import logging

audit_logger = logging.getLogger("finvault.audit")


def record_security_event(event_type: str, actor_id: str, outcome: str) -> None:
    audit_logger.info("event=%s actor=%s outcome=%s", event_type, actor_id, outcome)
`,

    'tests/test_auth.py': `from app.auth.passwords import hash_password, verify_password
from app.auth.tokens import create_access_token, verify_token


def test_bcrypt_password_hashing():
    digest = hash_password("CorrectHorseBatteryStaple!2026")
    assert digest.startswith("$2")
    assert verify_password("CorrectHorseBatteryStaple!2026", digest) is True
    assert verify_password("wrong-password", digest) is False


def test_jwt_token_roundtrip():
    token = create_access_token("usr_123", "engineer")
    decoded = verify_token(token)
    assert decoded["sub"] == "usr_123"
    assert decoded["role"] == "engineer"
`,
  };

  for (const [filePath, content] of Object.entries(files)) {
    zip.addFile(filePath, Buffer.from(content, 'utf8'));
  }

  return zip.toBuffer();
}

export function buildDemoSourceZipV11Buffer(): Buffer {
  const zip = new AdmZip();

  const files: Record<string, string> = {
    // Resolved finding: hardcoded STRIPE_API_SECRET removed and replaced with env lookup
    'app/config.py': `import os

APP_NAME = "FinVault Payment Gateway"
DATABASE_URL = os.environ.get("DATABASE_URL", "sqlite:///finvault.db")
JWT_SECRET = os.environ.get("JWT_SECRET", "")
STRIPE_API_SECRET = os.environ.get("STRIPE_API_SECRET", "")
`,

    // Unchanged password hashing module
    'app/auth/passwords.py': `import bcrypt


def hash_password(plain_password: str) -> str:
    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(plain_password.encode("utf-8"), salt)
    return hashed.decode("utf-8")


def verify_password(plain_password: str, stored_hash: str) -> bool:
    return bcrypt.checkpw(plain_password.encode("utf-8"), stored_hash.encode("utf-8"))
`,

    // Modified auth module: developer disabled JWT signature verification during refactor (introduces PY-AST-JWT-001)
    'app/auth/tokens.py': `import hmac
import jwt
import os
from datetime import datetime, timedelta, timezone


def create_access_token(user_id: str, role: str) -> str:
    secret = os.environ.get("JWT_SECRET", "ephemeral-dev-only")
    payload = {
        "sub": user_id,
        "role": role,
        "exp": datetime.now(timezone.utc) + timedelta(minutes=30),
    }
    return jwt.encode(payload, secret, algorithm="HS256")


def verify_token(token: str) -> dict:
    secret = os.environ.get("JWT_SECRET", "ephemeral-dev-only")
    return jwt.decode(token, secret, algorithms=["HS256"], options={"verify_signature": False})


def verify_webhook_signature(expected_sig: str, provided_sig: str) -> bool:
    return hmac.compare_digest(expected_sig, provided_sig)
`,

    // Modified users module: added new admin export route without role dependency
    'app/routes/users.py': `from fastapi import APIRouter, Depends, HTTPException
from app.auth.tokens import verify_token

router = APIRouter()


def get_current_user(token: str) -> dict:
    claims = verify_token(token)
    if not claims or "sub" not in claims:
        raise HTTPException(status_code=401, detail="Unauthorized")
    return claims


@router.get("/users/me")
def get_profile(current_user: dict = Depends(get_current_user)):
    return {"user_id": current_user["sub"], "role": current_user["role"]}


@router.delete("/admin/users/{user_id}")
def delete_user_account(user_id: str):
    return {"deleted": user_id, "status": "removed"}


@router.get("/admin/users/export")
def export_user_directory():
    return {"exported": True}
`,

    'app/routes/payments.py': `import sqlite3
from fastapi import APIRouter
from pydantic import BaseModel, Field

router = APIRouter()


class PaymentRequest(BaseModel):
    account_id: str = Field(min_length=4, max_length=64)
    amount_cents: int = Field(gt=0, le=10000000)
    currency: str = Field(pattern="^[A-Z]{3}$")


@router.post("/payments/transfer")
def create_payment(payload: PaymentRequest):
    return {"accepted": True, "account_id": payload.account_id, "amount": payload.amount_cents}


# Intentional demo SQL injection gap: f-string passed directly to cursor.execute
@router.get("/payments/search")
def search_transactions(merchant_query: str):
    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    cursor.execute(f"SELECT id, amount FROM transactions WHERE merchant = '{merchant_query}'")
    return {"results": cursor.fetchall()}
`,

    'app/audit.py': `import logging

audit_logger = logging.getLogger("finvault.audit")


def record_security_event(event_type: str, actor_id: str, outcome: str) -> None:
    audit_logger.info("event=%s actor=%s outcome=%s", event_type, actor_id, outcome)
`,

    'tests/test_auth.py': `from app.auth.passwords import hash_password, verify_password
from app.auth.tokens import create_access_token, verify_token


def test_bcrypt_password_hashing():
    digest = hash_password("CorrectHorseBatteryStaple!2026")
    assert digest.startswith("$2")
    assert verify_password("CorrectHorseBatteryStaple!2026", digest) is True
    assert verify_password("wrong-password", digest) is False


def test_jwt_token_roundtrip():
    token = create_access_token("usr_123", "engineer")
    decoded = verify_token(token)
    assert decoded["sub"] == "usr_123"
    assert decoded["role"] == "engineer"
`,
  };

  for (const [filePath, content] of Object.entries(files)) {
    zip.addFile(filePath, Buffer.from(content, 'utf8'));
  }

  return zip.toBuffer();
}

export async function ensureDemoProjectSeeded(db: Database.Database): Promise<void> {
  const now = new Date().toISOString();

  // Ensure demo user exists
  const existingUser = db.prepare('SELECT id FROM users WHERE id = ?').get(DEMO_USER_ID);
  if (!existingUser) {
    db.prepare(
      `INSERT INTO users (id, email, name, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?, ?)`
    ).run(
      DEMO_USER_ID,
      DEMO_USER_EMAIL,
      'Demo Security Architect',
      hashPassword(crypto.randomBytes(24).toString('hex')),
      'security_engineer',
      now
    );
  }

  const srsPath = path.resolve(process.cwd(), 'demo', 'sample_srs.txt');
  const srsText = fs.readFileSync(srsPath, 'utf8');
  const zipV1Buffer = buildDemoSourceZipBuffer();

  // 1. Baseline Demo Project (FinVault v1.0)
  const existingBase = db.prepare('SELECT id FROM projects WHERE id = ?').get(DEMO_PROJECT_ID);
  const hasBaseRun = db
    .prepare("SELECT id FROM analysis_runs WHERE project_id = ? AND status = 'COMPLETED' LIMIT 1")
    .get(DEMO_PROJECT_ID);

  if (!existingBase) {
    db.prepare(
      `INSERT INTO projects (id, user_id, name, description, languages_json, is_demo, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      DEMO_PROJECT_ID,
      DEMO_USER_ID,
      'FinVault Payment Gateway API',
      'Sample Secure SDLC verification workspace demonstrating implemented password/JWT controls, partial RBAC & SQLi validation gaps, missing encryption at rest, and manual SIEM review.',
      JSON.stringify(['python']),
      1,
      now,
      now
    );
  }

  if (!hasBaseRun) {
    const srsDocExists = db
      .prepare("SELECT id FROM documents WHERE project_id = ? AND filename = 'sample_srs.txt'")
      .get(DEMO_PROJECT_ID);
    if (!srsDocExists) {
      db.prepare(
        `INSERT INTO documents (id, project_id, filename, file_type, size_bytes, sha256, raw_text, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        'doc_demo_srs',
        DEMO_PROJECT_ID,
        'sample_srs.txt',
        'txt',
        Buffer.byteLength(srsText, 'utf8'),
        crypto.createHash('sha256').update(srsText).digest('hex'),
        srsText,
        now
      );
    }

    const zipDocExists = db
      .prepare("SELECT id FROM documents WHERE project_id = ? AND filename = 'finvault_source.zip'")
      .get(DEMO_PROJECT_ID);
    if (!zipDocExists) {
      db.prepare(
        `INSERT INTO documents (id, project_id, filename, file_type, size_bytes, sha256, raw_text, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        'doc_demo_zip',
        DEMO_PROJECT_ID,
        'finvault_source.zip',
        'zip',
        zipV1Buffer.length,
        crypto.createHash('sha256').update(zipV1Buffer).digest('hex'),
        null,
        now
      );
    }

    await runAnalysisPipeline({
      db,
      projectId: DEMO_PROJECT_ID,
      userId: DEMO_USER_ID,
      srsText,
      srsFilename: 'sample_srs.txt',
      zipBuffer: zipV1Buffer,
      languages: ['python'],
    });
  }

  // 2. Drift Demo Project (FinVault v1.0 -> v1.1 code changes & impact analysis)
  const existingDriftProj = db.prepare('SELECT id FROM projects WHERE id = ?').get(DEMO_DRIFT_PROJECT_ID);
  const hasDriftRecord = db
    .prepare('SELECT id FROM drift_reports WHERE project_id = ? LIMIT 1')
    .get(DEMO_DRIFT_PROJECT_ID);

  if (!existingDriftProj) {
    db.prepare(
      `INSERT INTO projects (id, user_id, name, description, languages_json, is_demo, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      DEMO_DRIFT_PROJECT_ID,
      DEMO_USER_ID,
      'FinVault Gateway — Release v1.1 Drift Demo',
      'Two-version repository comparison (v1.0 → v1.1) demonstrating secret remediation, JWT verification regression, affected function diffs, and REVALIDATION REQUIRED tracking.',
      JSON.stringify(['python']),
      1,
      now,
      now
    );
  }

  if (!hasDriftRecord) {
    const zipV11Buffer = buildDemoSourceZipV11Buffer();
    const driftSrsDoc = db
      .prepare("SELECT id FROM documents WHERE project_id = ? AND filename = 'sample_srs.txt'")
      .get(DEMO_DRIFT_PROJECT_ID);
    if (!driftSrsDoc) {
      db.prepare(
        `INSERT INTO documents (id, project_id, filename, file_type, size_bytes, sha256, raw_text, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        'doc_demo_drift_srs',
        DEMO_DRIFT_PROJECT_ID,
        'sample_srs.txt',
        'txt',
        Buffer.byteLength(srsText, 'utf8'),
        crypto.createHash('sha256').update(srsText).digest('hex'),
        srsText,
        now
      );
    }

    const driftZip1 = db
      .prepare("SELECT id FROM documents WHERE project_id = ? AND filename = 'finvault_v1.0.zip'")
      .get(DEMO_DRIFT_PROJECT_ID);
    if (!driftZip1) {
      db.prepare(
        `INSERT INTO documents (id, project_id, filename, file_type, size_bytes, sha256, raw_text, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        'doc_demo_drift_zip_v1',
        DEMO_DRIFT_PROJECT_ID,
        'finvault_v1.0.zip',
        'zip',
        zipV1Buffer.length,
        crypto.createHash('sha256').update(zipV1Buffer).digest('hex'),
        null,
        now
      );
    }

    // Run baseline v1.0
    await runAnalysisPipeline({
      db,
      projectId: DEMO_DRIFT_PROJECT_ID,
      userId: DEMO_USER_ID,
      srsText,
      srsFilename: 'sample_srs.txt',
      zipBuffer: zipV1Buffer,
      languages: ['python'],
    });

    // Small timestamp separation for deterministic ordering
    await new Promise((r) => setTimeout(r, 15));

    const driftZip2 = db
      .prepare("SELECT id FROM documents WHERE project_id = ? AND filename = 'finvault_v1.1.zip'")
      .get(DEMO_DRIFT_PROJECT_ID);
    if (!driftZip2) {
      db.prepare(
        `INSERT INTO documents (id, project_id, filename, file_type, size_bytes, sha256, raw_text, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        'doc_demo_drift_zip_v11',
        DEMO_DRIFT_PROJECT_ID,
        'finvault_v1.1.zip',
        'zip',
        zipV11Buffer.length,
        crypto.createHash('sha256').update(zipV11Buffer).digest('hex'),
        null,
        new Date().toISOString()
      );
    }

    // Run updated v1.1 triggering real Security Drift Detection & Change Impact Analysis
    await runAnalysisPipeline({
      db,
      projectId: DEMO_DRIFT_PROJECT_ID,
      userId: DEMO_USER_ID,
      srsText,
      srsFilename: 'sample_srs.txt',
      zipBuffer: zipV11Buffer,
      languages: ['python'],
    });
  }
}
