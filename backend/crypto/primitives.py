"""
QuantumShield Cryptographic Primitives Implementation
======================================================
Standards Conformance:
- NIST FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM-768, ML-KEM-1024)
- NIST FIPS 204: Module-Lattice-Based Digital Signature Algorithm (ML-DSA-65)
- RFC 7748: Elliptic Curves for Security (X25519)
- RFC 8032: Edwards-Curve Digital Signature Algorithm (Ed25519)
- RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF with SHA-256)
- NIST SP 800-38D: Galois/Counter Mode (AES-256-GCM)
"""

import os
import hashlib
from typing import Tuple, Optional

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
    MLKEM1024PrivateKey,
    MLKEM1024PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PrivateFormat,
    PublicFormat,
    NoEncryption,
    load_der_private_key,
    load_der_public_key,
)


class CryptoError(Exception):
    """Base exception for cryptographic failures."""
    pass


class AuthenticationFailure(CryptoError):
    """Raised when signature verification or AEAD tag verification fails."""
    pass


def pq_backend_available() -> bool:
    """Returns True as native NIST FIPS 203 & 204 primitives are available."""
    return True


# ==============================================================================
# 1. Post-Quantum KEM: ML-KEM-768 (NIST FIPS 203)
# ==============================================================================

class MLKEM768Engine:
    ALGORITHM_NAME = "ML-KEM-768"
    NIST_SECURITY_CATEGORY = 3
    PUBLIC_KEY_SIZE = 1184
    CIPHERTEXT_SIZE = 1088
    SHARED_SECRET_SIZE = 32

    @staticmethod
    def generate_keypair() -> Tuple[bytes, bytes]:
        sk = MLKEM768PrivateKey.generate()
        pk = sk.public_key()
        sk_der = sk.private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption())
        pk_raw = pk.public_bytes_raw()
        return sk_der, pk_raw

    @staticmethod
    def encapsulate(pk_bytes: bytes) -> Tuple[bytes, bytes]:
        try:
            pk = MLKEM768PublicKey.from_public_bytes(pk_bytes)
            ss, ct = pk.encapsulate()
            return ss, ct
        except Exception as e:
            raise CryptoError(f"ML-KEM-768 encapsulation failed: {e}") from e

    @staticmethod
    def decapsulate(sk_der: bytes, ct_bytes: bytes) -> bytes:
        try:
            sk = load_der_private_key(sk_der, password=None)
            if not isinstance(sk, MLKEM768PrivateKey):
                raise CryptoError("Provided key is not an ML-KEM-768 private key")
            return sk.decapsulate(ct_bytes)
        except Exception as e:
            raise CryptoError(f"ML-KEM-768 decapsulation failed: {e}") from e


# ==============================================================================
# 2. Post-Quantum KEM: ML-KEM-1024 (NIST FIPS 203)
# ==============================================================================

class MLKEM1024Engine:
    ALGORITHM_NAME = "ML-KEM-1024"
    NIST_SECURITY_CATEGORY = 5
    PUBLIC_KEY_SIZE = 1568
    CIPHERTEXT_SIZE = 1568
    SHARED_SECRET_SIZE = 32

    @staticmethod
    def generate_keypair() -> Tuple[bytes, bytes]:
        sk = MLKEM1024PrivateKey.generate()
        pk = sk.public_key()
        sk_der = sk.private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption())
        pk_raw = pk.public_bytes_raw()
        return sk_der, pk_raw

    @staticmethod
    def encapsulate(pk_bytes: bytes) -> Tuple[bytes, bytes]:
        try:
            pk = MLKEM1024PublicKey.from_public_bytes(pk_bytes)
            ss, ct = pk.encapsulate()
            return ss, ct
        except Exception as e:
            raise CryptoError(f"ML-KEM-1024 encapsulation failed: {e}") from e

    @staticmethod
    def decapsulate(sk_der: bytes, ct_bytes: bytes) -> bytes:
        try:
            sk = load_der_private_key(sk_der, password=None)
            if not isinstance(sk, MLKEM1024PrivateKey):
                raise CryptoError("Provided key is not an ML-KEM-1024 private key")
            return sk.decapsulate(ct_bytes)
        except Exception as e:
            raise CryptoError(f"ML-KEM-1024 decapsulation failed: {e}") from e


# ==============================================================================
# 3. Post-Quantum Signatures: ML-DSA-65 (NIST FIPS 204)
# ==============================================================================

class MLDSA65Engine:
    ALGORITHM_NAME = "ML-DSA-65"
    NIST_SECURITY_CATEGORY = 3
    PUBLIC_KEY_SIZE = 1952
    SIGNATURE_SIZE = 3309

    @staticmethod
    def generate_keypair() -> Tuple[bytes, bytes]:
        sk = MLDSA65PrivateKey.generate()
        pk = sk.public_key()
        sk_der = sk.private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption())
        pk_raw = pk.public_bytes_raw()
        return sk_der, pk_raw

    @staticmethod
    def sign(sk_der: bytes, message: bytes) -> bytes:
        try:
            sk = load_der_private_key(sk_der, password=None)
            if not isinstance(sk, MLDSA65PrivateKey):
                raise CryptoError("Provided key is not an ML-DSA-65 private key")
            return sk.sign(message)
        except Exception as e:
            raise CryptoError(f"ML-DSA-65 signing failed: {e}") from e

    @staticmethod
    def verify(pk_raw: bytes, signature: bytes, message: bytes) -> bool:
        try:
            pk = MLDSA65PublicKey.from_public_bytes(pk_raw)
            pk.verify(signature, message)
            return True
        except InvalidSignature as e:
            raise AuthenticationFailure("ML-DSA-65 signature verification failed: signature invalid") from e
        except Exception as e:
            raise AuthenticationFailure(f"ML-DSA-65 signature validation error: {e}") from e


# ==============================================================================
# 4. Classical Primitives: X25519 & Ed25519 (RFC 7748 & RFC 8032)
# ==============================================================================

class X25519Engine:
    ALGORITHM_NAME = "X25519"
    PUBLIC_KEY_SIZE = 32
    PRIVATE_KEY_SIZE = 32
    SHARED_SECRET_SIZE = 32

    @staticmethod
    def generate_keypair() -> Tuple[bytes, bytes]:
        sk = X25519PrivateKey.generate()
        sk_raw = sk.private_bytes_raw()
        pk_raw = sk.public_key().public_bytes_raw()
        return sk_raw, pk_raw

    @staticmethod
    def exchange(sk_raw: bytes, peer_pk_raw: bytes) -> bytes:
        try:
            sk = X25519PrivateKey.from_private_bytes(sk_raw)
            peer_pk = X25519PublicKey.from_public_bytes(peer_pk_raw)
            return sk.exchange(peer_pk)
        except Exception as e:
            raise CryptoError(f"X25519 key exchange failed: {e}") from e


class Ed25519Engine:
    ALGORITHM_NAME = "Ed25519"
    PUBLIC_KEY_SIZE = 32
    PRIVATE_KEY_SIZE = 32
    SIGNATURE_SIZE = 64

    @staticmethod
    def generate_keypair() -> Tuple[bytes, bytes]:
        sk = Ed25519PrivateKey.generate()
        sk_raw = sk.private_bytes_raw()
        pk_raw = sk.public_key().public_bytes_raw()
        return sk_raw, pk_raw

    @staticmethod
    def sign(sk_raw: bytes, message: bytes) -> bytes:
        try:
            sk = Ed25519PrivateKey.from_private_bytes(sk_raw)
            return sk.sign(message)
        except Exception as e:
            raise CryptoError(f"Ed25519 signing failed: {e}") from e

    @staticmethod
    def verify(pk_raw: bytes, signature: bytes, message: bytes) -> bool:
        try:
            pk = Ed25519PublicKey.from_public_bytes(pk_raw)
            pk.verify(signature, message)
            return True
        except InvalidSignature as e:
            raise AuthenticationFailure("Ed25519 signature verification failed: signature invalid") from e
        except Exception as e:
            raise AuthenticationFailure(f"Ed25519 signature validation error: {e}") from e


# ==============================================================================
# 5. Key Derivation: HKDF-SHA-256 (RFC 5869)
# ==============================================================================

class HKDFEngine:
    ALGORITHM_NAME = "HKDF-SHA-256"

    @staticmethod
    def derive_key(
        secret_material: bytes,
        salt: Optional[bytes] = None,
        info: bytes = b"",
        length: int = 32
    ) -> bytes:
        try:
            effective_salt = salt if salt is not None else b"\x00" * 32
            hkdf = HKDF(
                algorithm=hashes.SHA256(),
                length=length,
                salt=effective_salt,
                info=info,
                backend=None
            )
            return hkdf.derive(secret_material)
        except Exception as e:
            raise CryptoError(f"HKDF derivation failed: {e}") from e


# ==============================================================================
# 6. Authenticated Symmetric Encryption: AES-256-GCM (NIST SP 800-38D)
# ==============================================================================

class AESGCM256Engine:
    ALGORITHM_NAME = "AES-256-GCM"
    KEY_SIZE = 32        # 256 bits
    NONCE_SIZE = 12      # 96 bits standard GCM IV
    TAG_SIZE = 16        # 128 bits authentication tag

    @staticmethod
    def generate_dek() -> bytes:
        """Generate a cryptographically secure 256-bit Data Encryption Key."""
        return AESGCM.generate_key(bit_length=256)

    @staticmethod
    def encrypt(
        key: bytes,
        plaintext: bytes,
        aad: bytes = b"",
        nonce: Optional[bytes] = None
    ) -> Tuple[bytes, bytes]:
        """
        Encrypt plaintext using AES-256-GCM.
        Returns:
            (nonce_12b, ciphertext_with_tag)
        """
        if len(key) != AESGCM256Engine.KEY_SIZE:
            raise CryptoError(f"Invalid AES key length: {len(key)}, expected 32 bytes")
        
        iv = nonce if nonce is not None else os.urandom(AESGCM256Engine.NONCE_SIZE)
        try:
            aesgcm = AESGCM(key)
            ct_with_tag = aesgcm.encrypt(iv, plaintext, aad)
            return iv, ct_with_tag
        except Exception as e:
            raise CryptoError(f"AES-GCM encryption failed: {e}") from e

    @staticmethod
    def decrypt(
        key: bytes,
        nonce: bytes,
        ciphertext_with_tag: bytes,
        aad: bytes = b""
    ) -> bytes:
        """
        Decrypt and authenticate ciphertext using AES-256-GCM.
        Raises AuthenticationFailure if ciphertext or AAD has been tampered with.
        """
        if len(key) != AESGCM256Engine.KEY_SIZE:
            raise CryptoError(f"Invalid AES key length: {len(key)}, expected 32 bytes")
        if len(nonce) != AESGCM256Engine.NONCE_SIZE:
            raise CryptoError(f"Invalid nonce length: {len(nonce)}, expected 12 bytes")
        
        try:
            aesgcm = AESGCM(key)
            return aesgcm.decrypt(nonce, ciphertext_with_tag, aad)
        except InvalidTag as e:
            raise AuthenticationFailure("AES-256-GCM authentication failed: invalid tag (data has been tampered with or key is incorrect)") from e
        except Exception as e:
            raise CryptoError(f"AES-GCM decryption failed: {e}") from e


# ==============================================================================
# Helper Utilities: Fingerprints & Hashing
# ==============================================================================

def compute_key_fingerprint(public_key_bytes: bytes) -> str:
    """
    Computes a standardized SHA-256 hex fingerprint formatted in groups of 4:
    e.g. 'a1b2:c3d4:...'
    """
    digest = hashlib.sha256(public_key_bytes).hexdigest()
    return ":".join(digest[i:i+4] for i in range(0, len(digest), 4))


def compute_sha256_digest(data: bytes) -> str:
    """Computes SHA-256 hexadecimal hash."""
    return hashlib.sha256(data).hexdigest()
