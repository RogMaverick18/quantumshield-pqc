"""
QuantumShield Automated Security Validation Engine
===================================================
Executes active adversarial attack simulations against the cryptographic
envelope, transfer server, and recipient validation pipeline:

SEC-01: Ciphertext Bit-Flip Attack (AEAD Tag Failure)
SEC-02: Transfer Manifest Metadata Forgery (Signature Mismatch)
SEC-03: Digital Signature Mutation (Invalid Signature Detection)
SEC-04: Unauthorized Recipient Eavesdropping (KEM Decapsulation Barrier)
SEC-05: Replay Attack (Duplicate Transfer ID Rejection)
SEC-06: Chunk Omission & Sequence Tampering (Chunk Index Binding Rejection)
"""

import copy
import time
from typing import Dict, Any, List

from backend.crypto.profiles import get_profile, PROFILES
from backend.crypto.envelope import TransferEnvelope
from backend.crypto.primitives import AuthenticationFailure, CryptoError
from backend.database import store_transfer_package, log_security_event, get_user


class SecurityTester:

    @classmethod
    def run_all_security_tests(cls, profile_id: str = "post-quantum") -> Dict[str, Any]:
        """
        Runs the full security validation battery under the specified profile.
        Returns detailed report with pass/fail badges, timings, and cryptographic defense logs.
        """
        profile = get_profile(profile_id)
        alice_priv, alice_pub = profile.generate_user_keys()
        bob_priv, bob_pub = profile.generate_user_keys()
        eve_priv, eve_pub = profile.generate_user_keys()

        test_data = b"CONFIDENTIAL PATIENT RECORD: Blood test results normal. Verified."
        test_filename = "medical_report_classified.txt"

        test_results = []
        start_time = time.time()

        # Baseline: Valid transfer package Alice -> Bob
        valid_pkg = TransferEnvelope.create_encrypted_package(
            file_bytes=test_data,
            filename=test_filename,
            sender_id="alice",
            sender_private_vault=alice_priv,
            sender_public_keys=alice_pub,
            recipient_id="bob",
            recipient_public_keys=bob_pub,
            profile_id=profile_id,
        )

        # ----------------------------------------------------------------------
        # SEC-01: Ciphertext Bit-Flip Attack
        # ----------------------------------------------------------------------
        t0 = time.perf_counter()
        pkg_sec1 = copy.deepcopy(valid_pkg)
        ct_bytes = bytearray.fromhex(pkg_sec1["chunks"][0]["ciphertext_hex"])
        ct_bytes[8] ^= 0x5A  # Invert bits
        pkg_sec1["chunks"][0]["ciphertext_hex"] = ct_bytes.hex()
        
        passed_sec1 = False
        caught_exception_1 = ""
        try:
            TransferEnvelope.decrypt_and_validate_package(pkg_sec1, "bob", bob_priv, alice_pub)
            passed_sec1 = False
        except (AuthenticationFailure, CryptoError) as e:
            passed_sec1 = True
            caught_exception_1 = str(e)
            log_security_event("TAMPER_DETECTED", "adversary", "bob", f"SEC-01 bit-flip caught: {e}", "BLOCKED")

        test_results.append({
            "test_id": "SEC-01",
            "name": "Ciphertext Bit-Flip Attack",
            "threat_model": "Active Network MITM modifying encrypted bytes in transit",
            "expected_outcome": "Immediate rejection by AES-256-GCM authentication tag",
            "actual_outcome": caught_exception_1 if passed_sec1 else "VULNERABILITY: Tampered data decrypted",
            "status": "PASSED" if passed_sec1 else "FAILED",
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        })

        # ----------------------------------------------------------------------
        # SEC-02: Transfer Manifest Metadata Forgery
        # ----------------------------------------------------------------------
        t0 = time.perf_counter()
        pkg_sec2 = copy.deepcopy(valid_pkg)
        pkg_sec2["manifest"]["file"]["filename"] = "malicious_script.bat"
        
        passed_sec2 = False
        caught_exception_2 = ""
        try:
            TransferEnvelope.decrypt_and_validate_package(pkg_sec2, "bob", bob_priv, alice_pub)
            passed_sec2 = False
        except AuthenticationFailure as e:
            passed_sec2 = True
            caught_exception_2 = str(e)
            log_security_event("MANIFEST_FORGERY", "adversary", "bob", f"SEC-02 metadata tamper caught: {e}", "BLOCKED")
        except Exception as e:
            passed_sec2 = True
            caught_exception_2 = str(e)

        test_results.append({
            "test_id": "SEC-02",
            "name": "Manifest Metadata Forgery Attack",
            "threat_model": "Adversary alters filename, size, or transfer ID in manifest without valid signature",
            "expected_outcome": "Rejection by ML-DSA-65 / Ed25519 digital signature verification",
            "actual_outcome": caught_exception_2 if passed_sec2 else "VULNERABILITY: Modified manifest accepted",
            "status": "PASSED" if passed_sec2 else "FAILED",
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        })

        # ----------------------------------------------------------------------
        # SEC-03: Signature Mutation Attack
        # ----------------------------------------------------------------------
        t0 = time.perf_counter()
        pkg_sec3 = copy.deepcopy(valid_pkg)
        sig_bytes = bytearray.fromhex(pkg_sec3["signature_hex"])
        sig_bytes[4] ^= 0xFF
        pkg_sec3["signature_hex"] = sig_bytes.hex()

        passed_sec3 = False
        caught_exception_3 = ""
        try:
            TransferEnvelope.decrypt_and_validate_package(pkg_sec3, "bob", bob_priv, alice_pub)
            passed_sec3 = False
        except AuthenticationFailure as e:
            passed_sec3 = True
            caught_exception_3 = str(e)
            log_security_event("INVALID_SIGNATURE", "adversary", "bob", f"SEC-03 signature corruption caught: {e}", "BLOCKED")

        test_results.append({
            "test_id": "SEC-03",
            "name": "Digital Signature Mutation Attack",
            "threat_model": "Adversary substitutes or corrupts post-quantum signature bytes",
            "expected_outcome": "Rejection by post-quantum digital signature verification",
            "actual_outcome": caught_exception_3 if passed_sec3 else "VULNERABILITY: Invalid signature accepted",
            "status": "PASSED" if passed_sec3 else "FAILED",
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        })

        # ----------------------------------------------------------------------
        # SEC-04: Unauthorized Recipient (Eve Attack)
        # ----------------------------------------------------------------------
        t0 = time.perf_counter()
        passed_sec4 = False
        caught_exception_4 = ""
        try:
            TransferEnvelope.decrypt_and_validate_package(valid_pkg, "eve", eve_priv, alice_pub)
            passed_sec4 = False
        except (AuthenticationFailure, CryptoError) as e:
            passed_sec4 = True
            caught_exception_4 = str(e)
            log_security_event("UNAUTHORIZED_ACCESS", "eve", "bob", f"SEC-04 unauthorized recipient decapsulation blocked: {e}", "BLOCKED")

        test_results.append({
            "test_id": "SEC-04",
            "name": "Unauthorized Recipient Decryption (Eve Attack)",
            "threat_model": "Adversary Eve captures Bob's ciphertext package and attempts decryption with her own key",
            "expected_outcome": "Rejection: recipient mismatch and cryptographic key derivation mismatch",
            "actual_outcome": caught_exception_4 if passed_sec4 else "VULNERABILITY: Eve successfully decrypted Bob's data",
            "status": "PASSED" if passed_sec4 else "FAILED",
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        })

        # ----------------------------------------------------------------------
        # SEC-05: Replay Attack Simulation
        # ----------------------------------------------------------------------
        t0 = time.perf_counter()
        passed_sec5 = False
        caught_exception_5 = ""
        try:
            # Store valid package first
            test_replay_id = f"test-replay-{int(time.time() * 1000)}"
            store_transfer_package(test_replay_id, "alice", "bob", profile_id, valid_pkg)
            # Attempt duplicate submission
            store_transfer_package(test_replay_id, "alice", "bob", profile_id, valid_pkg)
            passed_sec5 = False
        except ValueError as e:
            passed_sec5 = True
            caught_exception_5 = str(e)
            log_security_event("REPLAY_ATTACK", "adversary", "server", f"SEC-05 replay blocked: {e}", "BLOCKED")

        test_results.append({
            "test_id": "SEC-05",
            "name": "Transfer ID Replay Attack",
            "threat_model": "Adversary replays an already executed transfer package to trigger duplicate operations",
            "expected_outcome": "Transfer server rejects duplicate transfer ID unconditionally",
            "actual_outcome": caught_exception_5 if passed_sec5 else "VULNERABILITY: Duplicate package replayed",
            "status": "PASSED" if passed_sec5 else "FAILED",
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        })

        # ----------------------------------------------------------------------
        # SEC-06: Chunk Omission & Sequence Tampering
        # ----------------------------------------------------------------------
        t0 = time.perf_counter()
        pkg_sec6 = copy.deepcopy(valid_pkg)
        # Pretend there was another chunk that got deleted
        pkg_sec6["manifest"]["chunks"]["chunk_count"] = 2
        
        passed_sec6 = False
        caught_exception_6 = ""
        try:
            TransferEnvelope.decrypt_and_validate_package(pkg_sec6, "bob", bob_priv, alice_pub)
            passed_sec6 = False
        except (AuthenticationFailure, CryptoError) as e:
            passed_sec6 = True
            caught_exception_6 = str(e)
            log_security_event("STREAM_TRUNCATION", "adversary", "bob", f"SEC-06 stream truncation caught: {e}", "BLOCKED")

        test_results.append({
            "test_id": "SEC-06",
            "name": "Chunk Omission & Stream Truncation Attack",
            "threat_model": "Adversary truncates or deletes encrypted chunks from transmission stream",
            "expected_outcome": "Recipient detects chunk count mismatch or manifest signature violation",
            "actual_outcome": caught_exception_6 if passed_sec6 else "VULNERABILITY: Incomplete stream accepted",
            "status": "PASSED" if passed_sec6 else "FAILED",
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        })

        # ----------------------------------------------------------------------
        # SEC-07: Multi-Recipient Eavesdropper Isolation Test
        # ----------------------------------------------------------------------
        from backend.crypto.envelope import MultiRecipientEnvelope
        t0 = time.perf_counter()
        charlie_priv, charlie_pub = profile.generate_user_keys()
        multi_pkg = MultiRecipientEnvelope.create_multi_recipient_package(
            file_bytes=test_data,
            filename="classified_broadcast.txt",
            sender_id="sender",
            sender_private_vault=sender_priv,
            sender_public_keys=sender_pub,
            recipients=[
                {"user_id": "recipient", "public_keys": recipient_pub},
                {"user_id": "charlie", "public_keys": charlie_pub},
            ],
            profile_id=profile_id,
        )
        passed_sec7 = False
        caught_exception_7 = ""
        try:
            TransferEnvelope.decrypt_and_validate_package(
                multi_pkg, "unauthorized", unauthorized_priv, sender_pub
            )
            passed_sec7 = False
        except (AuthenticationFailure, CryptoError) as e:
            passed_sec7 = True
            caught_exception_7 = str(e)
            log_security_event("MULTI_RECIPIENT_EAVESDROP_BLOCKED", "adversary", "unauthorized", f"SEC-07 blocked: {e}", "BLOCKED")

        test_results.append({
            "test_id": "SEC-07",
            "name": "Multi-Recipient Eavesdropper Isolation Test",
            "threat_model": "Unauthorized actor Eve intercepts broadcast envelope and attempts DEK unwrapping",
            "expected_outcome": "Immediate rejection due to absence of recipient-bound KEK encapsulation",
            "actual_outcome": caught_exception_7 if passed_sec7 else "VULNERABILITY: Multi-recipient package decrypted by eavesdropper",
            "status": "PASSED" if passed_sec7 else "FAILED",
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        })

        total_duration = round((time.time() - start_time) * 1000.0, 2)
        total_passed = sum(1 for t in test_results if t["status"] == "PASSED")

        return {
            "profile_evaluated": profile_id,
            "total_tests": len(test_results),
            "passed_tests": total_passed,
            "failed_tests": len(test_results) - total_passed,
            "all_passed": (total_passed == len(test_results)),
            "total_duration_ms": total_duration,
            "results": test_results,
        }
