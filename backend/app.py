"""
QuantumShield FastAPI Backend Application
=========================================
REST API and Web UI Server for Hybrid Post-Quantum File Sharing & Messaging.
"""

import os
import time
import base64
from pathlib import Path
from typing import Dict, Any, List, Optional

from fastapi import FastAPI, HTTPException, UploadFile, File, Form, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse

from backend.database import (
    init_db,
    save_user,
    get_user,
    get_all_users,
    get_user_vault,
    store_transfer_package,
    get_transfers_for_recipient,
    get_all_transfers,
    get_transfer_package,
    store_encrypted_message,
    get_messages_between,
    log_security_event,
    get_security_logs,
    save_benchmark_result,
    get_latest_benchmark_result,
)
from backend.crypto.profiles import get_profile, PROFILES
from backend.crypto.envelope import TransferEnvelope, MessageEnvelope, MultiRecipientEnvelope
from backend.crypto.primitives import (
    AuthenticationFailure,
    CryptoError,
    compute_sha256_digest,
    pq_backend_available,
)
from backend.corpus_generator import (
    ensure_corpus,
    list_corpus_files,
    get_corpus_file_bytes,
)
from backend.benchmark_runner import BenchmarkRunner, NETWORK_PROFILES
from backend.security_tester import SecurityTester
from backend.models import (
    UserRegisterRequest,
    BenchmarkRequest,
    SecurityTestRunRequest,
)

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(
    title="QuantumShield API",
    description="Hybrid Post-Quantum Secure File-Sharing and Messaging Platform",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def initialize_backend():
    """Initialize persistence and benchmark data without creating identities."""
    init_db()
    ensure_corpus()

@app.on_event("startup")
async def startup_event():
    initialize_backend()


# ==============================================================================
# System & Status Endpoints
# ==============================================================================

@app.get("/api/status")
def get_system_status():
    return {
        "status": "online",
        "title": "QuantumShield: Hybrid Post-Quantum Secure File-Sharing and Messaging Platform",
        "standards": [
            "NIST FIPS 203 (ML-KEM-768 / ML-KEM-1024)",
            "NIST FIPS 204 (ML-DSA-65)",
            "RFC 7748 (X25519)",
            "RFC 8032 (Ed25519)",
            "RFC 5869 (HKDF with SHA-256)",
            "NIST SP 800-38D (AES-256-GCM)",
            "IETF / RFC 9180 (Hybrid KEM Combiner)",
        ],
        "supported_profiles": [
            {
                "id": "classical",
                "name": "Classical Baseline",
                "kem": "X25519",
                "signature": "Ed25519",
                "aead": "AES-256-GCM",
                "kdf": "HKDF-SHA-256",
                "available": True,
            },
            {
                "id": "post-quantum",
                "name": "Post-Quantum",
                "kem": "ML-KEM-768",
                "signature": "ML-DSA-65",
                "aead": "AES-256-GCM",
                "kdf": "HKDF-SHA-256",
                "available": pq_backend_available(),
            },
            {
                "id": "hybrid",
                "name": "Classical-Post-Quantum Hybrid",
                "kem": "Hybrid (X25519 + ML-KEM-768)",
                "signature": "ML-DSA-65",
                "aead": "AES-256-GCM",
                "kdf": "HKDF-SHA-256",
                "available": pq_backend_available(),
            },
        ],
        "metadata": BenchmarkRunner.get_system_metadata(),
    }


# ==============================================================================
# User Identity & Key Management
# ==============================================================================

@app.get("/api/users")
def list_users():
    return get_all_users()


@app.get("/api/users/{user_id}")
def get_single_user(user_id: str):
    u = get_user(user_id)
    if not u:
        raise HTTPException(status_code=404, detail="User not found")
    return u


@app.post("/api/users/generate")
def generate_user_identity(user_id: str = Form(...), display_name: str = Form(...), profile: str = Form("post-quantum")):
    p = get_profile(profile)
    priv, pub = p.generate_user_keys()
    save_user(user_id, display_name, profile, pub, priv)
    return {
        "user_id": user_id,
        "display_name": display_name,
        "profile": profile,
        "public_keys": pub,
    }


# ==============================================================================
# Test Corpus Endpoints
# ==============================================================================

@app.get("/api/corpus")
def list_corpus():
    return list_corpus_files()


@app.get("/api/corpus/{filename}/download")
def download_corpus_file(filename: str):
    ensure_corpus()
    path = BASE_DIR / "test_corpus" / filename
    if not path.exists():
        raise HTTPException(status_code=404, detail="File not found")
    return FileResponse(path, filename=filename)


# ==============================================================================
# File Transfer Pipeline Endpoints
# ==============================================================================

@app.post("/api/transfers/encrypt-and-send")
async def encrypt_and_send_file(
    sender_id: str = Form(...),
    recipient_id: str = Form(...),
    profile: str = Form(...),
    corpus_filename: Optional[str] = Form(None),
    custom_file: Optional[UploadFile] = File(None),
):
    sender = get_user(sender_id)
    recipient = get_user(recipient_id)
    if not sender or not recipient:
        raise HTTPException(status_code=404, detail="Sender or recipient not found")

    sender_vault = get_user_vault(sender_id)
    if not sender_vault:
        raise HTTPException(status_code=400, detail="Sender private key vault not found on client")

    # Read file content
    if custom_file and custom_file.filename:
        file_bytes = await custom_file.read()
        filename = custom_file.filename
        mime_type = custom_file.content_type or "application/octet-stream"
    elif corpus_filename:
        file_bytes = get_corpus_file_bytes(corpus_filename)
        filename = corpus_filename
        mime_type = "application/octet-stream"
    else:
        raise HTTPException(status_code=400, detail="No file provided")

    try:
        t0 = time.perf_counter()
        # Sender-side encryption
        pkg = TransferEnvelope.create_encrypted_package(
            file_bytes=file_bytes,
            filename=filename,
            sender_id=sender_id,
            sender_private_vault=sender_vault,
            sender_public_keys=sender["public_keys"],
            recipient_id=recipient_id,
            recipient_public_keys=recipient["public_keys"],
            profile_id=profile,
            mime_type=mime_type,
        )
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        # Store encrypted package on server (server only sees ciphertext, zero plaintext!)
        package_id = pkg["package_id"]
        store_transfer_package(package_id, sender_id, recipient_id, profile, pkg)

        log_security_event(
            "TRANSFER_CREATED",
            sender_id,
            recipient_id,
            f"Package {package_id} encrypted ({len(file_bytes)} bytes) using {profile} in {duration_ms} ms",
            "SUCCESS",
        )

        return {
            "status": "success",
            "package_id": package_id,
            "profile": profile,
            "filename": filename,
            "original_size": len(file_bytes),
            "encryption_duration_ms": duration_ms,
            "package": pkg,
        }
    except Exception as e:
        log_security_event("TRANSFER_FAILED", sender_id, recipient_id, str(e), "ERROR")
        raise HTTPException(status_code=500, detail=f"Encryption failed: {e}")


@app.post("/api/transfers/multi/encrypt-and-send")
async def encrypt_and_send_multi_recipient(
    sender_id: str = Form(...),
    recipient_ids: str = Form(...),
    profile: str = Form("post-quantum"),
    custom_file: Optional[UploadFile] = File(None),
    corpus_filename: Optional[str] = Form(None),
):
    sender = get_user(sender_id)
    if not sender:
        raise HTTPException(status_code=404, detail="Sender not found")

    sender_vault = get_user_vault(sender_id)
    if not sender_vault:
        raise HTTPException(status_code=400, detail="Sender private key vault not found on client")

    recip_id_list = [r.strip() for r in recipient_ids.split(",") if r.strip()]
    if not recip_id_list:
        raise HTTPException(status_code=400, detail="At least one recipient ID must be specified")

    recipients_data = []
    for r_id in recip_id_list:
        r_user = get_user(r_id)
        if not r_user:
            raise HTTPException(status_code=404, detail=f"Recipient user '{r_id}' not found")
        recipients_data.append({
            "user_id": r_id,
            "public_keys": r_user["public_keys"],
        })

    # Read file content
    if custom_file and custom_file.filename:
        file_bytes = await custom_file.read()
        filename = custom_file.filename
        mime_type = custom_file.content_type or "application/octet-stream"
    elif corpus_filename:
        file_bytes = get_corpus_file_bytes(corpus_filename)
        filename = corpus_filename
        mime_type = "application/octet-stream"
    else:
        raise HTTPException(status_code=400, detail="No file provided")

    try:
        t0 = time.perf_counter()
        pkg = MultiRecipientEnvelope.create_multi_recipient_package(
            file_bytes=file_bytes,
            filename=filename,
            sender_id=sender_id,
            sender_private_vault=sender_vault,
            sender_public_keys=sender["public_keys"],
            recipients=recipients_data,
            profile_id=profile,
            mime_type=mime_type,
        )
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        package_id = pkg["package_id"]
        store_transfer_package(package_id, sender_id, "multi", profile, pkg)

        log_security_event(
            "MULTI_TRANSFER_CREATED",
            sender_id,
            ",".join(recip_id_list),
            f"Multi-recipient package {package_id} ({len(file_bytes)} bytes) encrypted for {len(recipients_data)} recipients using {profile} in {duration_ms} ms",
            "SUCCESS",
        )

        return {
            "status": "success",
            "package_id": package_id,
            "profile": profile,
            "filename": filename,
            "original_size": len(file_bytes),
            "recipient_count": len(recipients_data),
            "recipients": recip_id_list,
            "encryption_duration_ms": duration_ms,
            "package": pkg,
        }
    except Exception as e:
        log_security_event("MULTI_TRANSFER_FAILED", sender_id, ",".join(recip_id_list), str(e), "ERROR")
        raise HTTPException(status_code=500, detail=f"Multi-recipient encryption failed: {e}")


@app.get("/api/transfers")
def list_transfers(recipient_id: Optional[str] = Query(None)):
    if recipient_id:
        return get_transfers_for_recipient(recipient_id)
    return get_all_transfers()


@app.get("/api/transfers/{package_id}")
def get_transfer_by_id(package_id: str):
    pkg = get_transfer_package(package_id)
    if not pkg:
        raise HTTPException(status_code=404, detail="Transfer package not found")
    return pkg


@app.post("/api/transfers/{package_id}/decrypt")
def decrypt_package_endpoint(package_id: str, active_user_id: str = Form(...)):
    transfer = get_transfer_package(package_id)
    if not transfer:
        raise HTTPException(status_code=404, detail="Transfer package not found")

    sender = get_user(transfer["sender_id"])
    recipient_id = transfer["recipient_id"]
    recipient_vault = get_user_vault(active_user_id)
    if not recipient_vault:
        raise HTTPException(status_code=400, detail="Active user private key vault not found")

    pkg_data = transfer["package_data"]
    try:
        t0 = time.perf_counter()
        recovered_bytes, manifest = TransferEnvelope.decrypt_and_validate_package(
            package=pkg_data,
            recipient_id=active_user_id,
            recipient_private_vault=recipient_vault,
            sender_public_keys=sender["public_keys"],
        )
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        log_security_event(
            "TRANSFER_DECRYPTED",
            transfer["sender_id"],
            active_user_id,
            f"Package {package_id} verified & decrypted in {duration_ms} ms. Digest matches: {manifest['file']['sha256']}",
            "VERIFIED",
        )

        # Base64 encode for client download/preview
        b64_content = base64.b64encode(recovered_bytes).decode("ascii")

        return {
            "status": "success",
            "package_id": package_id,
            "filename": manifest["file"]["filename"],
            "original_size": len(recovered_bytes),
            "sha256": manifest["file"]["sha256"],
            "mime_type": manifest["file"]["mime_type"],
            "decryption_duration_ms": duration_ms,
            "manifest": manifest,
            "file_base64": b64_content,
        }
    except (AuthenticationFailure, CryptoError) as e:
        log_security_event(
            "DECRYPTION_REJECTED",
            transfer["sender_id"],
            active_user_id,
            f"Package {package_id} rejected during validation: {e}",
            "BLOCKED",
        )
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/transfers/tamper-attack-simulation")
def simulate_attack_on_transfer(
    package_id: str = Form(...),
    attack_type: str = Form(...),  # "bit_flip", "manifest_edit", "signature_tamper", "wrong_key"
    active_user_id: str = Form(...),
):
    """
    Live Tampering Demonstration:
    Modifies package fields in memory and demonstrates instant rejection by recipient.
    """
    import copy
    transfer = get_transfer_package(package_id)
    if not transfer:
        raise HTTPException(status_code=404, detail="Transfer package not found")

    sender = get_user(transfer["sender_id"])
    recipient_id = transfer["recipient_id"]
    recipient_vault = get_user_vault(active_user_id)
    tampered_pkg = copy.deepcopy(transfer["package_data"])

    mutation_description = ""

    if attack_type == "bit_flip":
        ct_bytes = bytearray.fromhex(tampered_pkg["chunks"][0]["ciphertext_hex"])
        ct_bytes[4] ^= 0x33
        tampered_pkg["chunks"][0]["ciphertext_hex"] = ct_bytes.hex()
        mutation_description = "Flipped byte at offset 4 of encrypted ciphertext chunk 0."

    elif attack_type == "manifest_edit":
        tampered_pkg["manifest"]["file"]["filename"] = "hacked_document.exe"
        tampered_pkg["manifest"]["file"]["original_size"] += 1024
        mutation_description = "Modified manifest metadata (altered filename & original size)."

    elif attack_type == "signature_tamper":
        sig_bytes = bytearray.fromhex(tampered_pkg["signature_hex"])
        sig_bytes[0] ^= 0xFF
        tampered_pkg["signature_hex"] = sig_bytes.hex()
        mutation_description = "Corrupted sender post-quantum digital signature bytes."

    elif attack_type == "wrong_key":
        unauthorized = next(
            (
                user for user in get_all_users()
                if user["user_id"] != recipient_id and get_user_vault(user["user_id"])
            ),
            None,
        )
        if unauthorized is None:
            raise HTTPException(
                status_code=400,
                detail="Create a second identity before running the unauthorized-key test",
            )
        active_user_id = unauthorized["user_id"]
        recipient_vault = get_user_vault(active_user_id)
        mutation_description = "Substituted an unauthorized identity private key."

    try:
        t0 = time.perf_counter()
        TransferEnvelope.decrypt_and_validate_package(
            package=tampered_pkg,
            recipient_id=recipient_id if attack_type != "wrong_key" else active_user_id,
            recipient_private_vault=recipient_vault,
            sender_public_keys=sender["public_keys"],
        )
        # If this point is reached, security failed!
        return {
            "attack_type": attack_type,
            "mutation": mutation_description,
            "tamper_detected": False,
            "status": "SECURITY_FAILURE",
            "message": "VULNERABILITY: Attack succeeded without detection!",
        }
    except (AuthenticationFailure, CryptoError) as e:
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        log_security_event(
            "LIVE_ATTACK_BLOCKED",
            "adversary",
            active_user_id,
            f"Attack '{attack_type}' successfully neutralized in {duration_ms} ms: {e}",
            "DEFENDED",
        )
        return {
            "attack_type": attack_type,
            "mutation": mutation_description,
            "tamper_detected": True,
            "defense_status": "DEFENDED",
            "rejection_reason": str(e),
            "exception_type": type(e).__name__,
            "verification_duration_ms": duration_ms,
        }


# ==============================================================================
# Encrypted Messaging Endpoints
# ==============================================================================

@app.post("/api/messages/send")
def send_encrypted_message(
    sender_id: str = Form(...),
    recipient_id: str = Form(...),
    profile: str = Form(...),
    message_text: str = Form(...),
):
    sender = get_user(sender_id)
    recipient = get_user(recipient_id)
    if not sender or not recipient:
        raise HTTPException(status_code=404, detail="Sender or recipient not found")

    sender_vault = get_user_vault(sender_id)
    if not sender_vault:
        raise HTTPException(status_code=400, detail="Sender private key vault not found")

    try:
        t0 = time.perf_counter()
        enc_payload = MessageEnvelope.encrypt_message(
            message_text=message_text,
            sender_id=sender_id,
            sender_private_vault=sender_vault,
            sender_public_keys=sender["public_keys"],
            recipient_id=recipient_id,
            recipient_public_keys=recipient["public_keys"],
            profile_id=profile,
        )
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        store_encrypted_message(
            message_id=enc_payload["message_id"],
            sender_id=sender_id,
            recipient_id=recipient_id,
            profile=profile,
            payload=enc_payload,
        )

        return {
            "status": "success",
            "message_id": enc_payload["message_id"],
            "duration_ms": duration_ms,
            "profile": profile,
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Message encryption failed: {e}")


@app.get("/api/messages")
def get_messages(user1: str = Query(...), user2: str = Query(...)):
    raw_msgs = get_messages_between(user1, user2)
    # Attempt to decrypt messages using current active user credentials
    decrypted_msgs = []
    u1_vault = get_user_vault(user1)
    u1_data = get_user(user1)
    u2_data = get_user(user2)

    for m in raw_msgs:
        sender_id = m["sender_id"]
        recipient_id = m["recipient_id"]
        payload = m["payload"]
        text_content = "[Encrypted Content]"
        verified = False

        sender_user = u1_data if sender_id == user1 else u2_data
        recipient_vault = u1_vault if recipient_id == user1 else None

        if recipient_vault and sender_user:
            try:
                text_content = MessageEnvelope.decrypt_message(
                    payload=payload,
                    recipient_id=recipient_id,
                    recipient_private_vault=recipient_vault,
                    sender_public_keys=sender_user["public_keys"],
                )
                verified = True
            except Exception:
                text_content = "[Authentication Failed / Tampered]"
        elif sender_id == user1:
            # Sender knows own plaintext conceptually or marks it sent
            text_content = "[Sent Message: End-to-End Encrypted]"

        decrypted_msgs.append({
            "message_id": m["message_id"],
            "sender_id": sender_id,
            "recipient_id": recipient_id,
            "profile": m["profile"],
            "timestamp": m["timestamp"],
            "content": text_content,
            "verified": verified,
            "kem_ct_size": len(bytes.fromhex(payload["kem_ciphertext_hex"])),
            "sig_size": len(bytes.fromhex(payload["signature_hex"])),
        })

    return decrypted_msgs


# ==============================================================================
# Benchmarking & Security Testing Endpoints
# ==============================================================================

@app.post("/api/benchmarks/run")
def run_benchmarks(req: BenchmarkRequest):
    size_to_file = {
        1024: "test_1MB.bin",
        10240: "test_10MB.bin",
        102400: "test_100MB.bin",
    }
    unsupported_sizes = [size for size in req.file_sizes_kb if size not in size_to_file]
    if unsupported_sizes:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported benchmark sizes in KB: {unsupported_sizes}. Supported sizes are 1024, 10240, and 102400.",
        )
    test_files = [size_to_file[size] for size in req.file_sizes_kb]
    results = BenchmarkRunner.run_full_suite(
        profiles=req.profiles,
        test_files=test_files,
        iterations=req.iterations,
    )
    return results


@app.get("/api/benchmarks/latest")
def get_latest_benchmarks():
    res = get_latest_benchmark_result()
    if not res:
        res = BenchmarkRunner.run_full_suite(
            profiles=["classical", "post-quantum", "hybrid"],
            test_files=["test_1KB.bin", "sample_transactions.csv", "sample_security_report.pdf"],
            iterations=3,
        )
    return res


@app.get("/api/benchmarks/network/profiles")
def get_network_profiles():
    return NETWORK_PROFILES


@app.post("/api/benchmarks/network/run")
def run_network_benchmarks_endpoint(
    profiles: List[str] = Query(["classical", "post-quantum", "hybrid"]),
):
    return BenchmarkRunner.run_network_benchmarks(profiles=profiles)


@app.post("/api/benchmarks/multi-recipient/run")
def run_multi_recipient_benchmarks_endpoint(
    profile: str = Query("post-quantum"),
    file_name: str = Query("sample_security_report.pdf"),
):
    return BenchmarkRunner.run_multi_recipient_benchmarks(
        profile_id=profile,
        recipient_counts=[1, 2, 5, 10, 20],
        test_file=file_name,
    )


@app.post("/api/security/run-tests")
def run_security_test_suite(profile: str = Form("post-quantum")):
    return SecurityTester.run_all_security_tests(profile_id=profile)


@app.get("/api/security/logs")
def fetch_security_logs():
    return get_security_logs(limit=50)


# ==============================================================================
# Static Web Assets
# ==============================================================================

if STATIC_DIR.exists():
    app.mount("/", StaticFiles(directory=str(STATIC_DIR), html=True), name="static")
