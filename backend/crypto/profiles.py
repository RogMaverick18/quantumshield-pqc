"""
QuantumShield Cryptographic Profiles
====================================
Implements the three comparative cryptographic suites:
1. Classical Baseline: X25519 + Ed25519 + AES-256-GCM
2. Post-Quantum:       ML-KEM-768 + ML-DSA-65 + AES-256-GCM
3. Classical-PQ Hybrid: Hybrid (X25519 + ML-KEM-768) + ML-DSA-65 + AES-256-GCM

All suites share the identical symmetric engine (AES-256-GCM) and KDF
(HKDF-SHA3-256) so that performance comparisons isolate the asymmetric
primitives and hybrid overhead precisely.
"""

from typing import Dict, Any, Tuple
from backend.crypto.primitives import (
    X25519Engine,
    Ed25519Engine,
    MLKEM768Engine,
    MLKEM1024Engine,
    MLDSA65Engine,
    compute_key_fingerprint,
    CryptoError,
    AuthenticationFailure,
)
from backend.crypto.hybrid_combiner import HybridKEMEngine


class CryptoProfile:
    PROFILE_ID: str = "base"
    DISPLAY_NAME: str = "Base Profile"
    KEY_EXCHANGE_ALGO: str = ""
    SIGNATURE_ALGO: str = ""
    AEAD_ALGO: str = "AES-256-GCM"
    KDF_ALGO: str = "HKDF-SHA3-256"

    @classmethod
    def generate_user_keys(cls) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """
        Generates full key material for a user under this profile.
        Returns:
            (private_vault_dict, public_identity_dict)
        """
        raise NotImplementedError

    @classmethod
    def encapsulate_to_recipient(cls, recipient_public_keys: Dict[str, str]) -> Tuple[bytes, str]:
        """
        Encapsulates shared secret to recipient.
        Returns:
            (shared_secret_32b, kem_ciphertext_hex)
        """
        raise NotImplementedError

    @classmethod
    def decapsulate_from_ciphertext(
        cls, private_vault: Dict[str, Any], kem_ciphertext_hex: str
    ) -> bytes:
        """
        Decapsulates shared secret using local private keys.
        Returns:
            shared_secret_32b
        """
        raise NotImplementedError

    @classmethod
    def sign_manifest(cls, private_vault: Dict[str, Any], manifest_bytes: bytes) -> str:
        """
        Signs canonical manifest bytes.
        Returns:
            signature_hex
        """
        raise NotImplementedError

    @classmethod
    def verify_manifest(
        cls, sender_public_keys: Dict[str, str], manifest_bytes: bytes, signature_hex: str
    ) -> bool:
        """
        Verifies manifest signature against sender public keys.
        Returns True or raises AuthenticationFailure.
        """
        raise NotImplementedError


# ==============================================================================
# 1. Classical Baseline Profile
# ==============================================================================

class ClassicalProfile(CryptoProfile):
    PROFILE_ID = "classical"
    DISPLAY_NAME = "Classical Baseline (X25519 + Ed25519)"
    KEY_EXCHANGE_ALGO = "X25519"
    SIGNATURE_ALGO = "Ed25519"

    @classmethod
    def generate_user_keys(cls) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        # Key exchange
        x_sk, x_pk = X25519Engine.generate_keypair()
        # Signature
        ed_sk, ed_pk = Ed25519Engine.generate_keypair()

        privates = {
            "profile": cls.PROFILE_ID,
            "x25519_sk_hex": x_sk.hex(),
            "ed25519_sk_hex": ed_sk.hex(),
        }
        publics = {
            "profile": cls.PROFILE_ID,
            "kem_pk_hex": x_pk.hex(),
            "sig_pk_hex": ed_pk.hex(),
            "kem_fingerprint": compute_key_fingerprint(x_pk),
            "sig_fingerprint": compute_key_fingerprint(ed_pk),
        }
        return privates, publics

    @classmethod
    def encapsulate_to_recipient(cls, recipient_public_keys: Dict[str, str]) -> Tuple[bytes, str]:
        recipient_pk = bytes.fromhex(recipient_public_keys["kem_pk_hex"])
        eph_sk, eph_pk = X25519Engine.generate_keypair()
        shared_secret = X25519Engine.exchange(eph_sk, recipient_pk)
        # Classical KEM ciphertext is the ephemeral public key
        kem_ciphertext_hex = eph_pk.hex()
        return shared_secret, kem_ciphertext_hex

    @classmethod
    def decapsulate_from_ciphertext(
        cls, private_vault: Dict[str, Any], kem_ciphertext_hex: str
    ) -> bytes:
        eph_pk = bytes.fromhex(kem_ciphertext_hex)
        x_sk = bytes.fromhex(private_vault["x25519_sk_hex"])
        return X25519Engine.exchange(x_sk, eph_pk)

    @classmethod
    def sign_manifest(cls, private_vault: Dict[str, Any], manifest_bytes: bytes) -> str:
        ed_sk = bytes.fromhex(private_vault["ed25519_sk_hex"])
        sig = Ed25519Engine.sign(ed_sk, manifest_bytes)
        return sig.hex()

    @classmethod
    def verify_manifest(
        cls, sender_public_keys: Dict[str, str], manifest_bytes: bytes, signature_hex: str
    ) -> bool:
        ed_pk = bytes.fromhex(sender_public_keys["sig_pk_hex"])
        sig = bytes.fromhex(signature_hex)
        return Ed25519Engine.verify(ed_pk, sig, manifest_bytes)


# ==============================================================================
# 2. Post-Quantum Profile
# ==============================================================================

class PostQuantumProfile(CryptoProfile):
    PROFILE_ID = "post-quantum"
    DISPLAY_NAME = "Post-Quantum (ML-KEM-768 + ML-DSA-65)"
    KEY_EXCHANGE_ALGO = "ML-KEM-768"
    SIGNATURE_ALGO = "ML-DSA-65"

    @classmethod
    def generate_user_keys(cls) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        # Key exchange
        kem_sk_der, kem_pk_raw = MLKEM768Engine.generate_keypair()
        # Signature
        dsa_sk_der, dsa_pk_raw = MLDSA65Engine.generate_keypair()

        privates = {
            "profile": cls.PROFILE_ID,
            "mlkem_sk_der_hex": kem_sk_der.hex(),
            "mldsa_sk_der_hex": dsa_sk_der.hex(),
        }
        publics = {
            "profile": cls.PROFILE_ID,
            "kem_pk_hex": kem_pk_raw.hex(),
            "sig_pk_hex": dsa_pk_raw.hex(),
            "kem_fingerprint": compute_key_fingerprint(kem_pk_raw),
            "sig_fingerprint": compute_key_fingerprint(dsa_pk_raw),
        }
        return privates, publics

    @classmethod
    def encapsulate_to_recipient(cls, recipient_public_keys: Dict[str, str]) -> Tuple[bytes, str]:
        kem_pk_raw = bytes.fromhex(recipient_public_keys["kem_pk_hex"])
        ss, ct = MLKEM768Engine.encapsulate(kem_pk_raw)
        return ss, ct.hex()

    @classmethod
    def decapsulate_from_ciphertext(
        cls, private_vault: Dict[str, Any], kem_ciphertext_hex: str
    ) -> bytes:
        kem_sk_der = bytes.fromhex(private_vault["mlkem_sk_der_hex"])
        kem_ct = bytes.fromhex(kem_ciphertext_hex)
        return MLKEM768Engine.decapsulate(kem_sk_der, kem_ct)

    @classmethod
    def sign_manifest(cls, private_vault: Dict[str, Any], manifest_bytes: bytes) -> str:
        dsa_sk_der = bytes.fromhex(private_vault["mldsa_sk_der_hex"])
        sig = MLDSA65Engine.sign(dsa_sk_der, manifest_bytes)
        return sig.hex()

    @classmethod
    def verify_manifest(
        cls, sender_public_keys: Dict[str, str], manifest_bytes: bytes, signature_hex: str
    ) -> bool:
        dsa_pk_raw = bytes.fromhex(sender_public_keys["sig_pk_hex"])
        sig = bytes.fromhex(signature_hex)
        return MLDSA65Engine.verify(dsa_pk_raw, sig, manifest_bytes)


# ==============================================================================
# 3. Classical-Post-Quantum Hybrid Profile
# ==============================================================================

class HybridProfile(CryptoProfile):
    PROFILE_ID = "hybrid"
    DISPLAY_NAME = "Hybrid (X25519+ML-KEM-768 + ML-DSA-65)"
    KEY_EXCHANGE_ALGO = "Hybrid-X25519-ML-KEM-768"
    SIGNATURE_ALGO = "ML-DSA-65"

    @classmethod
    def generate_user_keys(cls) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        # Hybrid KEM keypair
        privs, hybrid_pk = HybridKEMEngine.generate_keypair()
        # PQ signature keypair
        dsa_sk_der, dsa_pk_raw = MLDSA65Engine.generate_keypair()

        privates = {
            "profile": cls.PROFILE_ID,
            "hybrid_x25519_sk_hex": privs["x25519_sk"].hex(),
            "hybrid_mlkem_sk_der_hex": privs["mlkem_sk_der"].hex(),
            "mldsa_sk_der_hex": dsa_sk_der.hex(),
        }
        publics = {
            "profile": cls.PROFILE_ID,
            "kem_pk_hex": hybrid_pk.hex(),
            "sig_pk_hex": dsa_pk_raw.hex(),
            "kem_fingerprint": compute_key_fingerprint(hybrid_pk),
            "sig_fingerprint": compute_key_fingerprint(dsa_pk_raw),
        }
        return privates, publics

    @classmethod
    def encapsulate_to_recipient(cls, recipient_public_keys: Dict[str, str]) -> Tuple[bytes, str]:
        hybrid_pk = bytes.fromhex(recipient_public_keys["kem_pk_hex"])
        shared_secret, hybrid_ct = HybridKEMEngine.encapsulate(hybrid_pk)
        return shared_secret, hybrid_ct.hex()

    @classmethod
    def decapsulate_from_ciphertext(
        cls, private_vault: Dict[str, Any], kem_ciphertext_hex: str
    ) -> bytes:
        hybrid_ct = bytes.fromhex(kem_ciphertext_hex)
        privs = {
            "x25519_sk": bytes.fromhex(private_vault["hybrid_x25519_sk_hex"]),
            "mlkem_sk_der": bytes.fromhex(private_vault["hybrid_mlkem_sk_der_hex"]),
        }
        return HybridKEMEngine.decapsulate(privs, hybrid_ct)

    @classmethod
    def sign_manifest(cls, private_vault: Dict[str, Any], manifest_bytes: bytes) -> str:
        dsa_sk_der = bytes.fromhex(private_vault["mldsa_sk_der_hex"])
        sig = MLDSA65Engine.sign(dsa_sk_der, manifest_bytes)
        return sig.hex()

    @classmethod
    def verify_manifest(
        cls, sender_public_keys: Dict[str, str], manifest_bytes: bytes, signature_hex: str
    ) -> bool:
        dsa_pk_raw = bytes.fromhex(sender_public_keys["sig_pk_hex"])
        sig = bytes.fromhex(signature_hex)
        return MLDSA65Engine.verify(dsa_pk_raw, sig, manifest_bytes)


# Profile Registry
PROFILES = {
    "classical": ClassicalProfile,
    "post-quantum": PostQuantumProfile,
    "hybrid": HybridProfile,
}


def get_profile(profile_id: str) -> CryptoProfile:
    if profile_id not in PROFILES:
        raise ValueError(f"Unknown cryptographic profile: {profile_id}. Available: {list(PROFILES.keys())}")
    return PROFILES[profile_id]
