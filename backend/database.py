"""
QuantumShield SQLite Database Layer
===================================
Manages persistent storage for:
- User identities, public keys, and fingerprints
- Client private vault simulation (for seamless local demo interaction)
- Encrypted file packages & transfer state
- End-to-end encrypted messages
- Security event and tamper detection audit logs
- Historical benchmark runs
"""

import sqlite3
import json
import time
from typing import Dict, Any, List, Optional
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "quantumshield.db"


def get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()

    # Users Table (Public Directory)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            user_id TEXT PRIMARY KEY,
            display_name TEXT NOT NULL,
            profile TEXT NOT NULL,
            public_keys_json TEXT NOT NULL,
            created_at REAL NOT NULL
        )
    """)

    # Client Vaults Table (Local Private Key storage for demo actors)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS client_vaults (
            user_id TEXT PRIMARY KEY,
            private_vault_json TEXT NOT NULL,
            updated_at REAL NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(user_id)
        )
    """)

    # Transfer Packages Table (Store & Forward ciphertext, zero plaintext)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS transfers (
            package_id TEXT PRIMARY KEY,
            sender_id TEXT NOT NULL,
            recipient_id TEXT NOT NULL,
            profile TEXT NOT NULL,
            package_json TEXT NOT NULL,
            status TEXT DEFAULT 'pending',
            created_at REAL NOT NULL
        )
    """)

    # Encrypted Messages Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            message_id TEXT PRIMARY KEY,
            sender_id TEXT NOT NULL,
            recipient_id TEXT NOT NULL,
            profile TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            timestamp REAL NOT NULL
        )
    """)

    # Security & Tamper Audit Log Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL NOT NULL,
            event_type TEXT NOT NULL,
            sender_id TEXT,
            recipient_id TEXT,
            details TEXT NOT NULL,
            status TEXT NOT NULL
        )
    """)

    # Benchmark History Table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS benchmark_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL NOT NULL,
            results_json TEXT NOT NULL
        )
    """)

    conn.commit()
    conn.close()


# ==============================================================================
# User & Vault Management
# ==============================================================================

def save_user(
    user_id: str,
    display_name: str,
    profile: str,
    public_keys: Dict[str, Any],
    private_vault: Optional[Dict[str, Any]] = None,
):
    conn = get_db_connection()
    cursor = conn.cursor()
    now = time.time()

    cursor.execute("""
        INSERT INTO users (user_id, display_name, profile, public_keys_json, created_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(user_id) DO UPDATE SET
            display_name=excluded.display_name,
            profile=excluded.profile,
            public_keys_json=excluded.public_keys_json
    """, (user_id, display_name, profile, json.dumps(public_keys), now))

    if private_vault:
        cursor.execute("""
            INSERT INTO client_vaults (user_id, private_vault_json, updated_at)
            VALUES (?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                private_vault_json=excluded.private_vault_json,
                updated_at=excluded.updated_at
        """, (user_id, json.dumps(private_vault), now))

    conn.commit()
    conn.close()


def get_user(user_id: str) -> Optional[Dict[str, Any]]:
    conn = get_db_connection()
    cursor = conn.cursor()
    row = cursor.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
    conn.close()
    if not row:
        return None
    return {
        "user_id": row["user_id"],
        "display_name": row["display_name"],
        "profile": row["profile"],
        "public_keys": json.loads(row["public_keys_json"]),
        "created_at": row["created_at"],
    }


def get_all_users() -> List[Dict[str, Any]]:
    conn = get_db_connection()
    cursor = conn.cursor()
    rows = cursor.execute("SELECT * FROM users ORDER BY created_at ASC").fetchall()
    conn.close()
    return [
        {
            "user_id": r["user_id"],
            "display_name": r["display_name"],
            "profile": r["profile"],
            "public_keys": json.loads(r["public_keys_json"]),
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def get_user_vault(user_id: str) -> Optional[Dict[str, Any]]:
    conn = get_db_connection()
    cursor = conn.cursor()
    row = cursor.execute("SELECT private_vault_json FROM client_vaults WHERE user_id = ?", (user_id,)).fetchone()
    conn.close()
    if not row:
        return None
    return json.loads(row["private_vault_json"])


# ==============================================================================
# Transfers Management
# ==============================================================================

def store_transfer_package(
    package_id: str,
    sender_id: str,
    recipient_id: str,
    profile: str,
    package_data: Dict[str, Any]
):
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Check for replay attack (duplicate package_id)
    existing = cursor.execute("SELECT package_id FROM transfers WHERE package_id = ?", (package_id,)).fetchone()
    if existing:
        conn.close()
        raise ValueError(f"Replay detected: transfer ID '{package_id}' has already been processed")

    cursor.execute("""
        INSERT INTO transfers (package_id, sender_id, recipient_id, profile, package_json, status, created_at)
        VALUES (?, ?, ?, ?, ?, 'available', ?)
    """, (package_id, sender_id, recipient_id, profile, json.dumps(package_data), time.time()))
    conn.commit()
    conn.close()


def get_transfers_for_recipient(recipient_id: str) -> List[Dict[str, Any]]:
    conn = get_db_connection()
    cursor = conn.cursor()
    rows = cursor.execute(
        """
        SELECT * FROM transfers 
        WHERE recipient_id = ? 
           OR recipient_id = 'multi' 
           OR recipient_id LIKE ?
        ORDER BY created_at DESC
        """,
        (recipient_id, f"%{recipient_id}%")
    ).fetchall()
    conn.close()
    results = []
    for r in rows:
        pkg_data = json.loads(r["package_json"])
        if r["recipient_id"] == recipient_id:
            results.append({
                "package_id": r["package_id"],
                "sender_id": r["sender_id"],
                "recipient_id": r["recipient_id"],
                "profile": r["profile"],
                "package_data": pkg_data,
                "status": r["status"],
                "created_at": r["created_at"],
            })
        elif pkg_data.get("is_multi_recipient") or "recipient_envelopes" in pkg_data:
            if recipient_id in pkg_data.get("recipient_envelopes", {}):
                results.append({
                    "package_id": r["package_id"],
                    "sender_id": r["sender_id"],
                    "recipient_id": r["recipient_id"],
                    "profile": r["profile"],
                    "package_data": pkg_data,
                    "status": r["status"],
                    "created_at": r["created_at"],
                })
    return results


def get_all_transfers() -> List[Dict[str, Any]]:
    conn = get_db_connection()
    cursor = conn.cursor()
    rows = cursor.execute("SELECT * FROM transfers ORDER BY created_at DESC LIMIT 50").fetchall()
    conn.close()
    return [
        {
            "package_id": r["package_id"],
            "sender_id": r["sender_id"],
            "recipient_id": r["recipient_id"],
            "profile": r["profile"],
            "package_data": json.loads(r["package_json"]),
            "status": r["status"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def get_transfer_package(package_id: str) -> Optional[Dict[str, Any]]:
    conn = get_db_connection()
    cursor = conn.cursor()
    row = cursor.execute("SELECT * FROM transfers WHERE package_id = ?", (package_id,)).fetchone()
    conn.close()
    if not row:
        return None
    return {
        "package_id": row["package_id"],
        "sender_id": row["sender_id"],
        "recipient_id": row["recipient_id"],
        "profile": row["profile"],
        "package_data": json.loads(row["package_json"]),
        "status": row["status"],
        "created_at": row["created_at"],
    }


# ==============================================================================
# Encrypted Messaging
# ==============================================================================

def store_encrypted_message(
    message_id: str,
    sender_id: str,
    recipient_id: str,
    profile: str,
    payload: Dict[str, Any]
):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO messages (message_id, sender_id, recipient_id, profile, payload_json, timestamp)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (message_id, sender_id, recipient_id, profile, json.dumps(payload), time.time()))
    conn.commit()
    conn.close()


def get_messages_between(user1: str, user2: str) -> List[Dict[str, Any]]:
    conn = get_db_connection()
    cursor = conn.cursor()
    rows = cursor.execute("""
        SELECT * FROM messages
        WHERE (sender_id = ? AND recipient_id = ?) OR (sender_id = ? AND recipient_id = ?)
        ORDER BY timestamp ASC
    """, (user1, user2, user2, user1)).fetchall()
    conn.close()
    return [
        {
            "message_id": r["message_id"],
            "sender_id": r["sender_id"],
            "recipient_id": r["recipient_id"],
            "profile": r["profile"],
            "payload": json.loads(r["payload_json"]),
            "timestamp": r["timestamp"],
        }
        for r in rows
    ]


# ==============================================================================
# Security Audit Logs
# ==============================================================================

def log_security_event(
    event_type: str,
    sender_id: Optional[str],
    recipient_id: Optional[str],
    details: str,
    status: str
):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO security_logs (timestamp, event_type, sender_id, recipient_id, details, status)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (time.time(), event_type, sender_id, recipient_id, details, status))
    conn.commit()
    conn.close()


def get_security_logs(limit: int = 50) -> List[Dict[str, Any]]:
    conn = get_db_connection()
    cursor = conn.cursor()
    rows = cursor.execute(
        "SELECT * FROM security_logs ORDER BY timestamp DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [
        {
            "id": r["id"],
            "timestamp": r["timestamp"],
            "event_type": r["event_type"],
            "sender_id": r["sender_id"],
            "recipient_id": r["recipient_id"],
            "details": r["details"],
            "status": r["status"],
        }
        for r in rows
    ]


# ==============================================================================
# Benchmark Persistence
# ==============================================================================

def save_benchmark_result(results: Dict[str, Any]):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO benchmark_runs (timestamp, results_json)
        VALUES (?, ?)
    """, (time.time(), json.dumps(results)))
    conn.commit()
    conn.close()


def get_latest_benchmark_result() -> Optional[Dict[str, Any]]:
    conn = get_db_connection()
    cursor = conn.cursor()
    row = cursor.execute("SELECT results_json FROM benchmark_runs ORDER BY timestamp DESC LIMIT 1").fetchone()
    conn.close()
    if not row:
        return None
    return json.loads(row["results_json"])
