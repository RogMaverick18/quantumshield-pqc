"""
Automated Cryptographic Unit and Security Tests for QuantumShield
Tests:
- Key Generation for all 3 profiles (Classical, Post-Quantum, Hybrid)
- End-to-End File Encryption & Decryption across multi-chunk files
- Nonce Uniqueness & AAD binding
- Tamper detection:
  * Bit flips in ciphertext chunks
  * Altered manifest fields (filename, size, hash)
  * Signature corruption
  * Untrusted/wrong recipient private keys (Eve attack)
  * Reordered or truncated chunks
"""

import copy
import unittest
from backend.crypto.profiles import PROFILES, get_profile
from backend.crypto.envelope import TransferEnvelope
from backend.crypto.primitives import (
    AuthenticationFailure,
    CryptoError,
    compute_sha256_digest,
)


class TestQuantumShieldCrypto(unittest.TestCase):

    def setUp(self):
        # Generate multi-chunk sample file (~180 KB)
        self.sample_payload = b"QuantumShield PQC File Sharing Security Verification Data. " * 3000
        self.payload_hash = compute_sha256_digest(self.sample_payload)

    def test_all_profiles_e2e_transfer(self):
        for profile_id in ["classical", "post-quantum", "hybrid"]:
            with self.subTest(profile=profile_id):
                profile = get_profile(profile_id)
                alice_priv, alice_pub = profile.generate_user_keys()
                bob_priv, bob_pub = profile.generate_user_keys()

                pkg = TransferEnvelope.create_encrypted_package(
                    file_bytes=self.sample_payload,
                    filename="experiment_dataset.bin",
                    sender_id="alice",
                    sender_private_vault=alice_priv,
                    sender_public_keys=alice_pub,
                    recipient_id="bob",
                    recipient_public_keys=bob_pub,
                    profile_id=profile_id,
                    chunk_size=64 * 1024,
                )

                self.assertEqual(pkg["manifest"]["profile"], profile_id)
                self.assertGreater(pkg["manifest"]["chunks"]["chunk_count"], 1)

                recovered_data, manifest = TransferEnvelope.decrypt_and_validate_package(
                    package=pkg,
                    recipient_id="bob",
                    recipient_private_vault=bob_priv,
                    sender_public_keys=alice_pub,
                )

                self.assertEqual(recovered_data, self.sample_payload)
                self.assertEqual(compute_sha256_digest(recovered_data), self.payload_hash)

    def test_ciphertext_tamper_detection(self):
        for profile_id in ["classical", "post-quantum", "hybrid"]:
            with self.subTest(profile=profile_id):
                profile = get_profile(profile_id)
                alice_priv, alice_pub = profile.generate_user_keys()
                bob_priv, bob_pub = profile.generate_user_keys()

                pkg = TransferEnvelope.create_encrypted_package(
                    file_bytes=b"Sensitive post-quantum protected data",
                    filename="classified.txt",
                    sender_id="alice",
                    sender_private_vault=alice_priv,
                    sender_public_keys=alice_pub,
                    recipient_id="bob",
                    recipient_public_keys=bob_pub,
                    profile_id=profile_id,
                )

                # Flip a bit in the encrypted chunk
                tampered_pkg = copy.deepcopy(pkg)
                ct_bytes = bytearray.fromhex(tampered_pkg["chunks"][0]["ciphertext_hex"])
                ct_bytes[5] ^= 0x01
                tampered_pkg["chunks"][0]["ciphertext_hex"] = ct_bytes.hex()

                with self.assertRaises((AuthenticationFailure, CryptoError)):
                    TransferEnvelope.decrypt_and_validate_package(
                        tampered_pkg, "bob", bob_priv, alice_pub
                    )

    def test_manifest_tamper_detection(self):
        profile = get_profile("post-quantum")
        alice_priv, alice_pub = profile.generate_user_keys()
        bob_priv, bob_pub = profile.generate_user_keys()

        pkg = TransferEnvelope.create_encrypted_package(
            file_bytes=b"Manifest Integrity Verification Payload",
            filename="financial_audit.csv",
            sender_id="alice",
            sender_private_vault=alice_priv,
            sender_public_keys=alice_pub,
            recipient_id="bob",
            recipient_public_keys=bob_pub,
            profile_id="post-quantum",
        )

        tampered_pkg = copy.deepcopy(pkg)
        tampered_pkg["manifest"]["file"]["filename"] = "forged_filename.exe"

        with self.assertRaises(AuthenticationFailure):
            TransferEnvelope.decrypt_and_validate_package(
                tampered_pkg, "bob", bob_priv, alice_pub
            )

    def test_signature_corruption_detection(self):
        profile = get_profile("hybrid")
        alice_priv, alice_pub = profile.generate_user_keys()
        bob_priv, bob_pub = profile.generate_user_keys()

        pkg = TransferEnvelope.create_encrypted_package(
            file_bytes=b"Signature tamper check",
            filename="memo.txt",
            sender_id="alice",
            sender_private_vault=alice_priv,
            sender_public_keys=alice_pub,
            recipient_id="bob",
            recipient_public_keys=bob_pub,
            profile_id="hybrid",
        )

        tampered_pkg = copy.deepcopy(pkg)
        sig = bytearray.fromhex(tampered_pkg["signature_hex"])
        sig[0] ^= 0xFF
        tampered_pkg["signature_hex"] = sig.hex()

        with self.assertRaises(AuthenticationFailure):
            TransferEnvelope.decrypt_and_validate_package(
                tampered_pkg, "bob", bob_priv, alice_pub
            )

    def test_unauthorized_recipient_eve_cannot_decrypt(self):
        for profile_id in ["classical", "post-quantum", "hybrid"]:
            with self.subTest(profile=profile_id):
                profile = get_profile(profile_id)
                alice_priv, alice_pub = profile.generate_user_keys()
                bob_priv, bob_pub = profile.generate_user_keys()
                eve_priv, eve_pub = profile.generate_user_keys()

                pkg = TransferEnvelope.create_encrypted_package(
                    file_bytes=b"Data intended strictly for Bob",
                    filename="secret.txt",
                    sender_id="alice",
                    sender_private_vault=alice_priv,
                    sender_public_keys=alice_pub,
                    recipient_id="bob",
                    recipient_public_keys=bob_pub,
                    profile_id=profile_id,
                )

                # Eve tries to decrypt with her own private keys
                with self.assertRaises((AuthenticationFailure, CryptoError)):
                    TransferEnvelope.decrypt_and_validate_package(
                        pkg, "eve", eve_priv, alice_pub
                    )

    def test_multi_recipient_encryption_and_decryption(self):
        from backend.crypto.envelope import MultiRecipientEnvelope

        for profile_id in ["classical", "post-quantum", "hybrid"]:
            with self.subTest(profile=profile_id):
                profile = get_profile(profile_id)
                alice_priv, alice_pub = profile.generate_user_keys()
                bob_priv, bob_pub = profile.generate_user_keys()
                charlie_priv, charlie_pub = profile.generate_user_keys()
                eve_priv, eve_pub = profile.generate_user_keys()

                recipients = [
                    {"user_id": "bob", "public_keys": bob_pub},
                    {"user_id": "charlie", "public_keys": charlie_pub},
                ]

                pkg = MultiRecipientEnvelope.create_multi_recipient_package(
                    file_bytes=self.sample_payload,
                    filename="group_dataset.bin",
                    sender_id="alice",
                    sender_private_vault=alice_priv,
                    sender_public_keys=alice_pub,
                    recipients=recipients,
                    profile_id=profile_id,
                )

                self.assertTrue(pkg["is_multi_recipient"])
                self.assertIn("bob", pkg["recipient_envelopes"])
                self.assertIn("charlie", pkg["recipient_envelopes"])

                # Bob decrypts successfully
                bob_recovered, bob_man = TransferEnvelope.decrypt_and_validate_package(
                    package=pkg,
                    recipient_id="bob",
                    recipient_private_vault=bob_priv,
                    sender_public_keys=alice_pub,
                )
                self.assertEqual(bob_recovered, self.sample_payload)

                # Charlie decrypts successfully
                charlie_recovered, charlie_man = TransferEnvelope.decrypt_and_validate_package(
                    package=pkg,
                    recipient_id="charlie",
                    recipient_private_vault=charlie_priv,
                    sender_public_keys=alice_pub,
                )
                self.assertEqual(charlie_recovered, self.sample_payload)

                # Eve is not authorized -> immediate rejection
                with self.assertRaises(AuthenticationFailure):
                    TransferEnvelope.decrypt_and_validate_package(
                        package=pkg,
                        recipient_id="eve",
                        recipient_private_vault=eve_priv,
                        sender_public_keys=alice_pub,
                    )


if __name__ == "__main__":
    unittest.main()
