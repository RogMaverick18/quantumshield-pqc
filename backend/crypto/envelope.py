"""
QuantumShield File Encryption Envelope & Canonical Manifest
============================================================
Implements:
1. Canonical, deterministically serializable Transfer Manifest.
2. Chunked AES-256-GCM Authenticated Encryption with chunk binding (anti-reordering, anti-truncation).
3. HKDF-SHA-256 Key Encryption Key (KEK) derivation with strict domain and transfer context.
4. DEK (Data Encryption Key) wrapping and unwrapping.
5. Digital signature generation and verification.
6. End-to-end file packaging and reconstruction with tamper detection.
7. Multi-Recipient Broadcast DEK Wrapping (O(1) payload ciphertext, O(N) KEM overhead).
"""

import os
import json
import uuid
import time
from typing import Dict, Any, List, Tuple, Optional
from backend.crypto.primitives import (
    AESGCM256Engine,
    HKDFEngine,
    compute_sha256_digest,
    CryptoError,
    AuthenticationFailure,
)
from backend.crypto.profiles import get_profile, CryptoProfile

DEFAULT_CHUNK_SIZE = 64 * 1024  # 64 KB per chunk


class TransferEnvelope:
    PROTOCOL_VERSION = "QuantumShield-1.0"
    KEK_SALT = b"QuantumShield-v1-KEK-Wrap-Salt"

    @classmethod
    def serialize_canonical_manifest(cls, manifest_dict: Dict[str, Any]) -> bytes:
        """
        Produces strict canonical JSON bytes for signature generation & verification.
        Keys are sorted deterministically, whitespaces eliminated.
        """
        return json.dumps(manifest_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @classmethod
    def create_encrypted_package(
        cls,
        file_bytes: bytes,
        filename: str,
        sender_id: str,
        sender_private_vault: Dict[str, Any],
        sender_public_keys: Dict[str, Any],
        recipient_id: str,
        recipient_public_keys: Dict[str, Any],
        profile_id: str = "post-quantum",
        mime_type: str = "application/octet-stream",
        chunk_size: int = DEFAULT_CHUNK_SIZE,
    ) -> Dict[str, Any]:
        """
        Full Sender-side pipeline:
        1. Generates unique transfer ID & fresh random 256-bit DEK.
        2. Encrypts file in authenticated chunks using AES-256-GCM with per-chunk nonce & AAD binding.
        3. Encapsulates shared secret to recipient using chosen profile (Classical, PQ, or Hybrid).
        4. Derives KEK via HKDF-SHA-256 bound to transfer_id & users.
        5. Encrypts/wraps DEK under KEK.
        6. Constructs canonical manifest and signs it with sender's private key.
        7. Returns complete encrypted package.
        """
        profile = get_profile(profile_id)
        transfer_id = str(uuid.uuid4())
        original_size = len(file_bytes)
        file_sha256 = compute_sha256_digest(file_bytes)

        # 1. Fresh Data Encryption Key (DEK)
        dek = AESGCM256Engine.generate_dek()

        # 2. Chunked encryption
        chunks_encrypted = []
        all_ciphertext_bytes = bytearray()
        total_chunks = (original_size + chunk_size - 1) // chunk_size if original_size > 0 else 1

        for idx in range(total_chunks):
            start = idx * chunk_size
            end = min(start + chunk_size, original_size)
            chunk_data = file_bytes[start:end] if original_size > 0 else b""
            is_final = (idx == total_chunks - 1)

            # Authenticated Associated Data binds chunk index, total chunks, and transfer_id
            aad = f"{transfer_id}:{idx}:{total_chunks}:{int(is_final)}".encode("utf-8")
            nonce, ct_with_tag = AESGCM256Engine.encrypt(dek, chunk_data, aad=aad)
            all_ciphertext_bytes.extend(ct_with_tag)

            chunks_encrypted.append({
                "index": idx,
                "nonce_hex": nonce.hex(),
                "ciphertext_hex": ct_with_tag.hex(),
                "is_final": is_final,
            })

        ciphertext_sha256 = compute_sha256_digest(bytes(all_ciphertext_bytes))

        # 3. KEM Shared Secret Encapsulation
        shared_secret, kem_ciphertext_hex = profile.encapsulate_to_recipient(recipient_public_keys)

        # 4. KEK derivation via HKDF-SHA-256 bound to transfer metadata
        kek_info = f"{cls.PROTOCOL_VERSION}:KEK:{transfer_id}:{sender_id}:{recipient_id}".encode("utf-8")
        kek = HKDFEngine.derive_key(
            secret_material=shared_secret,
            salt=cls.KEK_SALT,
            info=kek_info,
            length=32
        )

        # 5. Wrap DEK
        dek_wrap_aad = f"{cls.PROTOCOL_VERSION}:WRAPPED_DEK:{transfer_id}".encode("utf-8")
        dek_nonce, wrapped_dek_bytes = AESGCM256Engine.encrypt(kek, dek, aad=dek_wrap_aad)

        # 6. Canonical Manifest Construction
        manifest = {
            "version": cls.PROTOCOL_VERSION,
            "transfer_id": transfer_id,
            "timestamp": time.time(),
            "profile": profile_id,
            "algorithms": {
                "key_exchange": profile.KEY_EXCHANGE_ALGO,
                "signature": profile.SIGNATURE_ALGO,
                "aead": profile.AEAD_ALGO,
                "kdf": profile.KDF_ALGO,
            },
            "sender": {
                "user_id": sender_id,
                "kem_fingerprint": sender_public_keys.get("kem_fingerprint", ""),
                "sig_fingerprint": sender_public_keys.get("sig_fingerprint", ""),
            },
            "recipient": {
                "user_id": recipient_id,
                "kem_fingerprint": recipient_public_keys.get("kem_fingerprint", ""),
                "sig_fingerprint": recipient_public_keys.get("sig_fingerprint", ""),
            },
            "file": {
                "filename": filename,
                "original_size": original_size,
                "sha256": file_sha256,
                "mime_type": mime_type,
            },
            "chunks": {
                "chunk_size": chunk_size,
                "chunk_count": total_chunks,
                "ciphertext_sha256": ciphertext_sha256,
            },
        }

        # 7. Sign Manifest
        canonical_manifest_bytes = cls.serialize_canonical_manifest(manifest)
        signature_hex = profile.sign_manifest(sender_private_vault, canonical_manifest_bytes)

        # 8. Complete Encrypted Package
        return {
            "package_id": transfer_id,
            "manifest": manifest,
            "signature_hex": signature_hex,
            "kem_ciphertext_hex": kem_ciphertext_hex,
            "wrapped_dek": {
                "nonce_hex": dek_nonce.hex(),
                "ciphertext_hex": wrapped_dek_bytes.hex(),
            },
            "chunks": chunks_encrypted,
        }

    @classmethod
    def decrypt_and_validate_package(
        cls,
        package: Dict[str, Any],
        recipient_id: str,
        recipient_private_vault: Dict[str, Any],
        sender_public_keys: Dict[str, Any],
    ) -> Tuple[bytes, Dict[str, Any]]:
        """
        Full Recipient-side verification and decryption pipeline:
        Supports both single-recipient and multi-recipient packages.
        """
        manifest = package.get("manifest")
        if not manifest:
            raise CryptoError("Package contains no manifest")

        # Delegate multi-recipient packages automatically
        if package.get("is_multi_recipient") or "recipient_envelopes" in package:
            return MultiRecipientEnvelope.decrypt_multi_recipient_package(
                package=package,
                recipient_id=recipient_id,
                recipient_private_vault=recipient_private_vault,
                sender_public_keys=sender_public_keys,
            )

        profile_id = manifest.get("profile")
        profile = get_profile(profile_id)
        transfer_id = manifest.get("transfer_id")
        claimed_sender = manifest.get("sender", {}).get("user_id")
        claimed_recipient = manifest.get("recipient", {}).get("user_id")

        # Step 1: Verify recipient matches
        if claimed_recipient != recipient_id:
            raise AuthenticationFailure(
                f"Recipient mismatch: package is addressed to '{claimed_recipient}', but current user is '{recipient_id}'"
            )

        # Step 2: Validate sender's digital signature over the manifest
        signature_hex = package.get("signature_hex")
        if not signature_hex:
            raise AuthenticationFailure("Transfer package has no digital signature")

        canonical_manifest_bytes = cls.serialize_canonical_manifest(manifest)
        profile.verify_manifest(sender_public_keys, canonical_manifest_bytes, signature_hex)

        # Step 3: Decapsulate shared secret
        kem_ciphertext_hex = package.get("kem_ciphertext_hex")
        if not kem_ciphertext_hex:
            raise CryptoError("Missing KEM ciphertext in package")

        shared_secret = profile.decapsulate_from_ciphertext(
            recipient_private_vault, kem_ciphertext_hex
        )

        # Step 4: Re-derive KEK via HKDF-SHA-256
        kek_info = f"{cls.PROTOCOL_VERSION}:KEK:{transfer_id}:{claimed_sender}:{claimed_recipient}".encode("utf-8")
        kek = HKDFEngine.derive_key(
            secret_material=shared_secret,
            salt=cls.KEK_SALT,
            info=kek_info,
            length=32
        )

        # Step 5: Unwrap DEK
        wrapped_dek_info = package.get("wrapped_dek", {})
        dek_nonce = bytes.fromhex(wrapped_dek_info["nonce_hex"])
        wrapped_dek_ct = bytes.fromhex(wrapped_dek_info["ciphertext_hex"])
        dek_wrap_aad = f"{cls.PROTOCOL_VERSION}:WRAPPED_DEK:{transfer_id}".encode("utf-8")
        
        dek = AESGCM256Engine.decrypt(kek, dek_nonce, wrapped_dek_ct, aad=dek_wrap_aad)

        # Step 6: Decrypt and authenticate all chunks
        chunks = package.get("chunks", [])
        expected_chunk_count = manifest.get("chunks", {}).get("chunk_count", 0)
        if len(chunks) != expected_chunk_count:
            raise AuthenticationFailure(
                f"Chunk count mismatch: expected {expected_chunk_count}, received {len(chunks)}"
            )

        reconstructed_data = bytearray()
        all_ciphertext_bytes = bytearray()

        for idx, chunk in enumerate(chunks):
            if chunk.get("index") != idx:
                raise AuthenticationFailure(f"Chunk order violation: expected index {idx}, got {chunk.get('index')}")

            is_final = (idx == expected_chunk_count - 1)
            nonce = bytes.fromhex(chunk["nonce_hex"])
            ct_with_tag = bytes.fromhex(chunk["ciphertext_hex"])
            all_ciphertext_bytes.extend(ct_with_tag)

            aad = f"{transfer_id}:{idx}:{expected_chunk_count}:{int(is_final)}".encode("utf-8")
            pt_chunk = AESGCM256Engine.decrypt(dek, nonce, ct_with_tag, aad=aad)
            reconstructed_data.extend(pt_chunk)

        # Step 7: Verify ciphertext hash and plaintext digest
        expected_ct_sha256 = manifest.get("chunks", {}).get("ciphertext_sha256")
        actual_ct_sha256 = compute_sha256_digest(bytes(all_ciphertext_bytes))
        if expected_ct_sha256 and actual_ct_sha256 != expected_ct_sha256:
            raise AuthenticationFailure("Ciphertext stream digest mismatch: encrypted payload modified")

        expected_file_sha256 = manifest.get("file", {}).get("sha256")
        actual_file_sha256 = compute_sha256_digest(bytes(reconstructed_data))
        if actual_file_sha256 != expected_file_sha256:
            raise AuthenticationFailure(
                f"Plaintext file integrity check failed: expected {expected_file_sha256}, got {actual_file_sha256}"
            )

        return bytes(reconstructed_data), manifest


class MultiRecipientEnvelope:
    """
    Multi-Recipient Broadcast File Protection Pipeline.
    Novelty vs. Olushola & Meenakshi (Frontiers in Physics, 2026):
    - Olushola & Meenakshi require re-encrypting the payload N times for N recipients (O(N * FileSize)).
    - MultiRecipientEnvelope encrypts the file ONCE with a 256-bit AES-GCM DEK (O(1) payload ciphertext).
    - Wraps the DEK independently for each recipient using their KEM public key (O(N * KEM_CT_Size)).
    - Total bandwidth/storage savings scale asymptotically up to 99% for large files.
    """
    PROTOCOL_VERSION = "QuantumShield-Multi-1.0"
    KEK_SALT = b"QuantumShield-v1-Multi-KEK-Salt"

    @classmethod
    def serialize_canonical_manifest(cls, manifest_dict: Dict[str, Any]) -> bytes:
        return json.dumps(manifest_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @classmethod
    def create_multi_recipient_package(
        cls,
        file_bytes: bytes,
        filename: str,
        sender_id: str,
        sender_private_vault: Dict[str, Any],
        sender_public_keys: Dict[str, Any],
        recipients: List[Dict[str, Any]],
        profile_id: str = "post-quantum",
        mime_type: str = "application/octet-stream",
        chunk_size: int = DEFAULT_CHUNK_SIZE,
    ) -> Dict[str, Any]:
        if not recipients:
            raise CryptoError("At least one recipient must be specified for multi-recipient packaging")

        profile = get_profile(profile_id)
        transfer_id = str(uuid.uuid4())
        original_size = len(file_bytes)
        file_sha256 = compute_sha256_digest(file_bytes)

        # 1. Single fresh Data Encryption Key (DEK)
        dek = AESGCM256Engine.generate_dek()

        # 2. Chunked encryption (O(1) bulk ciphertext)
        chunks_encrypted = []
        all_ciphertext_bytes = bytearray()
        total_chunks = (original_size + chunk_size - 1) // chunk_size if original_size > 0 else 1

        for idx in range(total_chunks):
            start = idx * chunk_size
            end = min(start + chunk_size, original_size)
            chunk_data = file_bytes[start:end] if original_size > 0 else b""
            is_final = (idx == total_chunks - 1)

            aad = f"{transfer_id}:{idx}:{total_chunks}:{int(is_final)}".encode("utf-8")
            nonce, ct_with_tag = AESGCM256Engine.encrypt(dek, chunk_data, aad=aad)
            all_ciphertext_bytes.extend(ct_with_tag)

            chunks_encrypted.append({
                "index": idx,
                "nonce_hex": nonce.hex(),
                "ciphertext_hex": ct_with_tag.hex(),
                "is_final": is_final,
            })

        ciphertext_sha256 = compute_sha256_digest(bytes(all_ciphertext_bytes))

        # 3. Wrap DEK independently for each recipient (O(N) KEM overhead)
        recipient_envelopes = {}
        manifest_recipients = []

        for recip in recipients:
            r_id = recip["user_id"]
            r_pub = recip["public_keys"]

            # Encapsulate shared secret to recipient's KEM public key
            shared_secret, kem_ct_hex = profile.encapsulate_to_recipient(r_pub)

            # Derive recipient-specific KEK
            kek_info = f"{cls.PROTOCOL_VERSION}:KEK:{transfer_id}:{sender_id}:{r_id}".encode("utf-8")
            kek = HKDFEngine.derive_key(
                secret_material=shared_secret,
                salt=cls.KEK_SALT,
                info=kek_info,
                length=32
            )

            # Wrap DEK under recipient's KEK
            dek_wrap_aad = f"{cls.PROTOCOL_VERSION}:WRAPPED_DEK:{transfer_id}:{r_id}".encode("utf-8")
            dek_nonce, wrapped_dek_bytes = AESGCM256Engine.encrypt(kek, dek, aad=dek_wrap_aad)

            recipient_envelopes[r_id] = {
                "kem_ciphertext_hex": kem_ct_hex,
                "wrapped_dek": {
                    "nonce_hex": dek_nonce.hex(),
                    "ciphertext_hex": wrapped_dek_bytes.hex(),
                },
                "kem_fingerprint": r_pub.get("kem_fingerprint", ""),
            }

            manifest_recipients.append({
                "user_id": r_id,
                "kem_fingerprint": r_pub.get("kem_fingerprint", ""),
            })

        # 4. Canonical Manifest
        manifest = {
            "version": cls.PROTOCOL_VERSION,
            "transfer_id": transfer_id,
            "timestamp": time.time(),
            "profile": profile_id,
            "is_multi_recipient": True,
            "algorithms": {
                "key_exchange": profile.KEY_EXCHANGE_ALGO,
                "signature": profile.SIGNATURE_ALGO,
                "aead": profile.AEAD_ALGO,
                "kdf": profile.KDF_ALGO,
            },
            "sender": {
                "user_id": sender_id,
                "kem_fingerprint": sender_public_keys.get("kem_fingerprint", ""),
                "sig_fingerprint": sender_public_keys.get("sig_fingerprint", ""),
            },
            "recipients": manifest_recipients,
            "file": {
                "filename": filename,
                "original_size": original_size,
                "sha256": file_sha256,
                "mime_type": mime_type,
            },
            "chunks": {
                "chunk_size": chunk_size,
                "chunk_count": total_chunks,
                "ciphertext_sha256": ciphertext_sha256,
            },
        }

        # 5. Sign Canonical Manifest
        canonical_bytes = cls.serialize_canonical_manifest(manifest)
        signature_hex = profile.sign_manifest(sender_private_vault, canonical_bytes)

        return {
            "package_id": transfer_id,
            "manifest": manifest,
            "signature_hex": signature_hex,
            "is_multi_recipient": True,
            "recipient_envelopes": recipient_envelopes,
            "chunks": chunks_encrypted,
        }

    @classmethod
    def decrypt_multi_recipient_package(
        cls,
        package: Dict[str, Any],
        recipient_id: str,
        recipient_private_vault: Dict[str, Any],
        sender_public_keys: Dict[str, Any],
    ) -> Tuple[bytes, Dict[str, Any]]:
        manifest = package.get("manifest")
        if not manifest:
            raise CryptoError("Package contains no manifest")

        profile_id = manifest.get("profile")
        profile = get_profile(profile_id)
        transfer_id = manifest.get("transfer_id")
        claimed_sender = manifest.get("sender", {}).get("user_id")

        # 1. Verify recipient is authorized
        recip_envs = package.get("recipient_envelopes", {})
        if recipient_id not in recip_envs:
            raise AuthenticationFailure(
                f"Unauthorized recipient: '{recipient_id}' is not in authorized recipients for package '{transfer_id}'"
            )

        # 2. Verify sender digital signature over canonical manifest
        signature_hex = package.get("signature_hex")
        if not signature_hex:
            raise AuthenticationFailure("Transfer package has no digital signature")

        canonical_bytes = cls.serialize_canonical_manifest(manifest)
        profile.verify_manifest(sender_public_keys, canonical_bytes, signature_hex)

        # 3. Extract recipient envelope
        my_env = recip_envs[recipient_id]
        kem_ct_hex = my_env.get("kem_ciphertext_hex")
        if not kem_ct_hex:
            raise CryptoError(f"Missing KEM ciphertext for recipient '{recipient_id}'")

        # 4. Decapsulate shared secret
        shared_secret = profile.decapsulate_from_ciphertext(recipient_private_vault, kem_ct_hex)

        # 5. Re-derive KEK
        kek_info = f"{cls.PROTOCOL_VERSION}:KEK:{transfer_id}:{claimed_sender}:{recipient_id}".encode("utf-8")
        kek = HKDFEngine.derive_key(
            secret_material=shared_secret,
            salt=cls.KEK_SALT,
            info=kek_info,
            length=32
        )

        # 6. Unwrap DEK
        wrapped_dek_info = my_env.get("wrapped_dek", {})
        dek_nonce = bytes.fromhex(wrapped_dek_info["nonce_hex"])
        wrapped_dek_ct = bytes.fromhex(wrapped_dek_info["ciphertext_hex"])
        dek_wrap_aad = f"{cls.PROTOCOL_VERSION}:WRAPPED_DEK:{transfer_id}:{recipient_id}".encode("utf-8")

        dek = AESGCM256Engine.decrypt(kek, dek_nonce, wrapped_dek_ct, aad=dek_wrap_aad)

        # 7. Decrypt and verify all chunks
        chunks = package.get("chunks", [])
        expected_chunk_count = manifest.get("chunks", {}).get("chunk_count", 0)
        if len(chunks) != expected_chunk_count:
            raise AuthenticationFailure(
                f"Chunk count mismatch: expected {expected_chunk_count}, received {len(chunks)}"
            )

        reconstructed_data = bytearray()
        all_ciphertext_bytes = bytearray()

        for idx, chunk in enumerate(chunks):
            if chunk.get("index") != idx:
                raise AuthenticationFailure(f"Chunk order violation: expected index {idx}, got {chunk.get('index')}")

            is_final = (idx == expected_chunk_count - 1)
            nonce = bytes.fromhex(chunk["nonce_hex"])
            ct_with_tag = bytes.fromhex(chunk["ciphertext_hex"])
            all_ciphertext_bytes.extend(ct_with_tag)

            aad = f"{transfer_id}:{idx}:{expected_chunk_count}:{int(is_final)}".encode("utf-8")
            pt_chunk = AESGCM256Engine.decrypt(dek, nonce, ct_with_tag, aad=aad)
            reconstructed_data.extend(pt_chunk)

        # 8. Integrity check
        expected_ct_sha256 = manifest.get("chunks", {}).get("ciphertext_sha256")
        actual_ct_sha256 = compute_sha256_digest(bytes(all_ciphertext_bytes))
        if expected_ct_sha256 and actual_ct_sha256 != expected_ct_sha256:
            raise AuthenticationFailure("Ciphertext stream digest mismatch: encrypted payload modified")

        expected_file_sha256 = manifest.get("file", {}).get("sha256")
        actual_file_sha256 = compute_sha256_digest(bytes(reconstructed_data))
        if actual_file_sha256 != expected_file_sha256:
            raise AuthenticationFailure(
                f"Plaintext file integrity check failed: expected {expected_file_sha256}, got {actual_file_sha256}"
            )

        return bytes(reconstructed_data), manifest


class MessageEnvelope:
    PROTOCOL_VERSION = "QuantumShield-Msg-1.0"
    MSG_SALT = b"QuantumShield-v1-Message-Key-Salt"

    @classmethod
    def encrypt_message(
        cls,
        message_text: str,
        sender_id: str,
        sender_private_vault: Dict[str, Any],
        sender_public_keys: Dict[str, Any],
        recipient_id: str,
        recipient_public_keys: Dict[str, Any],
        profile_id: str = "post-quantum",
    ) -> Dict[str, Any]:
        """
        Encrypts an instant message using recipient public key and signs manifest with sender private key.
        """
        profile = get_profile(profile_id)
        message_id = str(uuid.uuid4())
        msg_bytes = message_text.encode("utf-8")
        timestamp = time.time()

        # 1. Encapsulate shared secret
        shared_secret, kem_ciphertext_hex = profile.encapsulate_to_recipient(recipient_public_keys)

        # 2. Derive message key via HKDF-SHA-256
        info = f"{cls.PROTOCOL_VERSION}:{message_id}:{sender_id}:{recipient_id}".encode("utf-8")
        msg_key = HKDFEngine.derive_key(shared_secret, salt=cls.MSG_SALT, info=info, length=32)

        # 3. Encrypt message payload via AES-256-GCM
        aad = f"{message_id}:{sender_id}:{recipient_id}:{timestamp}".encode("utf-8")
        nonce, ct_with_tag = AESGCM256Engine.encrypt(msg_key, msg_bytes, aad=aad)

        # 4. Manifest & Signature
        manifest = {
            "version": cls.PROTOCOL_VERSION,
            "message_id": message_id,
            "timestamp": timestamp,
            "profile": profile_id,
            "sender_id": sender_id,
            "recipient_id": recipient_id,
        }
        manifest_bytes = json.dumps(manifest, sort_keys=True).encode("utf-8")
        signature_hex = profile.sign_manifest(sender_private_vault, manifest_bytes)

        return {
            "message_id": message_id,
            "manifest": manifest,
            "signature_hex": signature_hex,
            "kem_ciphertext_hex": kem_ciphertext_hex,
            "nonce_hex": nonce.hex(),
            "ciphertext_hex": ct_with_tag.hex(),
        }

    @classmethod
    def decrypt_message(
        cls,
        payload: Dict[str, Any],
        recipient_id: str,
        recipient_private_vault: Dict[str, Any],
        sender_public_keys: Dict[str, Any],
    ) -> str:
        manifest = payload["manifest"]
        if manifest["recipient_id"] != recipient_id:
            raise AuthenticationFailure("Message recipient mismatch")

        profile_id = manifest["profile"]
        profile = get_profile(profile_id)

        # 1. Verify sender signature
        manifest_bytes = json.dumps(manifest, sort_keys=True).encode("utf-8")
        profile.verify_manifest(sender_public_keys, manifest_bytes, payload["signature_hex"])

        # 2. Decapsulate shared secret
        shared_secret = profile.decapsulate_from_ciphertext(
            recipient_private_vault, payload["kem_ciphertext_hex"]
        )

        # 3. Derive message key
        info = f"{cls.PROTOCOL_VERSION}:{manifest['message_id']}:{manifest['sender_id']}:{recipient_id}".encode("utf-8")
        msg_key = HKDFEngine.derive_key(shared_secret, salt=cls.MSG_SALT, info=info, length=32)

        # 4. Decrypt & authenticate
        nonce = bytes.fromhex(payload["nonce_hex"])
        ct_with_tag = bytes.fromhex(payload["ciphertext_hex"])
        aad = f"{manifest['message_id']}:{manifest['sender_id']}:{recipient_id}:{manifest['timestamp']}".encode("utf-8")
        pt = AESGCM256Engine.decrypt(msg_key, nonce, ct_with_tag, aad=aad)

        return pt.decode("utf-8")
