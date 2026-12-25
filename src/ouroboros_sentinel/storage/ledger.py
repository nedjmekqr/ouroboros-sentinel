"""SQLite WAL ledger for nonces, attestations, clients, and USDC income."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional


class AttestationLedger:
    """Thread-safe SQLite ledger for nonces, audits, clients, and revenue."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self.db_path = db_path
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            if self.db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL;")
                self._conn.execute("PRAGMA synchronous=FULL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS oracle_state (
                    key TEXT PRIMARY KEY,
                    value INTEGER NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                INSERT OR IGNORE INTO oracle_state (key, value)
                VALUES ('next_nonce', 1)
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS attestations (
                    nonce INTEGER PRIMARY KEY,
                    repository TEXT NOT NULL,
                    patch_sha256 TEXT NOT NULL,
                    audit_passed INTEGER NOT NULL,
                    cwe_violations INTEGER NOT NULL,
                    eip712_digest TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    payload_json TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS clients (
                    client_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    repository TEXT NOT NULL UNIQUE,
                    contact_email TEXT NOT NULL DEFAULT '',
                    plan_tier TEXT NOT NULL DEFAULT 'standard',
                    status TEXT NOT NULL DEFAULT 'lead',
                    monthly_retainer_usdc REAL NOT NULL DEFAULT 0.0,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS income_records (
                    income_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    client_id INTEGER,
                    repository TEXT NOT NULL DEFAULT '',
                    amount_usdc REAL NOT NULL,
                    tx_hash TEXT NOT NULL DEFAULT '',
                    chain_id INTEGER NOT NULL DEFAULT 8453,
                    status TEXT NOT NULL DEFAULT 'settled',
                    notes TEXT NOT NULL DEFAULT '',
                    recorded_at REAL NOT NULL,
                    FOREIGN KEY (client_id) REFERENCES clients(client_id)
                )
                """
            )
            self._conn.commit()

    def current_nonce(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM oracle_state WHERE key = 'next_nonce'"
            ).fetchone()
            return int(row["value"]) if row else 1

    def allocate_nonce(self) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM oracle_state WHERE key = 'next_nonce'"
            ).fetchone()
            nonce = int(row["value"]) if row else 1
            self._conn.execute(
                "UPDATE oracle_state SET value = ? WHERE key = 'next_nonce'",
                (nonce + 1,),
            )
            self._conn.commit()
            return nonce

    def record_attestation(
        self,
        nonce: int,
        repository: str,
        patch_sha256: str,
        audit_passed: bool,
        cwe_violations: int,
        attestation: Dict[str, Any],
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO attestations (
                    nonce, repository, patch_sha256, audit_passed,
                    cwe_violations, eip712_digest, created_at, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    nonce,
                    repository,
                    patch_sha256,
                    1 if audit_passed else 0,
                    cwe_violations,
                    attestation.get("eip712_digest", ""),
                    time.time(),
                    json.dumps(attestation, separators=(",", ":")),
                ),
            )
            self._conn.commit()

    def recent_attestations(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT nonce, repository, patch_sha256, audit_passed,
                       cwe_violations, eip712_digest, created_at
                FROM attestations
                ORDER BY nonce DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def upsert_client(
        self,
        name: str,
        repository: str,
        contact_email: str = "",
        plan_tier: str = "standard",
        status: str = "lead",
        monthly_retainer_usdc: float = 0.0,
    ) -> Dict[str, Any]:
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO clients (
                    name, repository, contact_email, plan_tier,
                    status, monthly_retainer_usdc, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(repository) DO UPDATE SET
                    name = excluded.name,
                    contact_email = excluded.contact_email,
                    plan_tier = excluded.plan_tier,
                    status = excluded.status,
                    monthly_retainer_usdc = excluded.monthly_retainer_usdc,
                    updated_at = excluded.updated_at
                """,
                (
                    name,
                    repository,
                    contact_email,
                    plan_tier,
                    status,
                    float(monthly_retainer_usdc),
                    now,
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM clients WHERE repository = ?", (repository,)
            ).fetchone()
            return dict(row)

    def list_clients(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM clients ORDER BY updated_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def record_income(
        self,
        amount_usdc: float,
        repository: str = "",
        client_id: Optional[int] = None,
        tx_hash: str = "",
        chain_id: int = 8453,
        status: str = "settled",
        notes: str = "",
    ) -> Dict[str, Any]:
        now = time.time()
        with self._lock:
            if client_id is None and repository:
                c_row = self._conn.execute(
                    "SELECT client_id FROM clients WHERE repository = ?",
                    (repository,),
                ).fetchone()
                if c_row:
                    client_id = int(c_row["client_id"])
            cur = self._conn.execute(
                """
                INSERT INTO income_records (
                    client_id, repository, amount_usdc, tx_hash,
                    chain_id, status, notes, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    client_id,
                    repository,
                    float(amount_usdc),
                    tx_hash,
                    int(chain_id),
                    status,
                    notes,
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM income_records WHERE income_id = ?",
                (cur.lastrowid,),
            ).fetchone()
            return dict(row)

    def list_income(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM income_records ORDER BY recorded_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def revenue_summary(self) -> Dict[str, Any]:
        with self._lock:
            settled = self._conn.execute(
                "SELECT COALESCE(SUM(amount_usdc), 0.0) AS total "
                "FROM income_records WHERE status IN ('settled', 'verified')"
            ).fetchone()["total"]
            pending = self._conn.execute(
                "SELECT COALESCE(SUM(amount_usdc), 0.0) AS total "
                "FROM income_records WHERE status = 'pending'"
            ).fetchone()["total"]
            active_clients = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM clients WHERE status = 'active'"
            ).fetchone()["cnt"]
            total_clients = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM clients"
            ).fetchone()["cnt"]
            return {
                "settled_usdc_total": round(float(settled), 2),
                "pending_usdc_total": round(float(pending), 2),
                "active_clients": int(active_clients),
                "total_clients": int(total_clients),
            }

    def close(self) -> None:
        with self._lock:
            self._conn.close()
