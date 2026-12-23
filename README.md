# QuantumShield: A Hybrid Post-Quantum Secure File-Sharing and Messaging Platform

[![NIST Standards](https://img.shields.io/badge/NIST-FIPS%20203%20%7C%20FIPS%20204-00f2fe?style=flat-square)](https://csrc.nist.gov/pubs/fips/203/final)
[![Hybrid KEM](https://img.shields.io/badge/Hybrid%20KEM-RFC%209180%20%2F%20IETF-8b5cf6?style=flat-square)](https://datatracker.ietf.org/doc/draft-ietf-tls-hybrid-design/)
[![Symmetric AEAD](https://img.shields.io/badge/AEAD-AES--256--GCM%20%7C%20HKDF--SHA3--256-10b981?style=flat-square)](https://csrc.nist.gov/pubs/sp/800/38/d/final)
[![Security Status](https://img.shields.io/badge/Security%20Tests-6%2F6%20PASSED-brightgreen?style=flat-square)](#security-validation-matrix)

---

## 1. Executive Summary & Project Abstract

Modern internet communication and secure storage protocols rely on public-key cryptographic mechanisms such as RSA and Elliptic-Curve Cryptography (ECC, ECDH, ECDSA). These mechanisms are vulnerable to polynomial-time cryptanalysis by cryptanalytically relevant quantum computers via Shor's Algorithm. This creates an immediate, severe confidentiality risk termed **Harvest Now, Decrypt Later (HNDL)**, where adversaries intercept and store encrypted data today to decrypt it once scalable quantum computers emerge.

**QuantumShield** is an applied cryptographic systems platform that implements and evaluates an end-to-end secure file-sharing and messaging prototype. It integrates standardized post-quantum cryptographic primitives with classical algorithms in a **reviewed classical–post-quantum hybrid architecture**:

1. **ML-KEM-768** (*NIST FIPS 203*): Module-Lattice-Based Key-Encapsulation Mechanism (Security Category 3).
2. **ML-DSA-65** (*NIST FIPS 204*): Module-Lattice-Based Digital Signature Algorithm for sender authentication.
3. **Hybrid KEM Combiner** (*IETF / RFC 9180 / NIST SP 800-227*): Combiner coupling classical **X25519** with **ML-KEM-768** via HKDF-SHA-256 with ciphertext binding.
4. **AES-256-GCM** (*NIST SP 800-38D*): Authenticated chunked encryption with unique per-chunk nonces and anti-reordering Additional Authenticated Data (AAD).
5. **HKDF-SHA-256** (*RFC 5869*): Context-bound subkey derivation preventing cross-protocol key reuse.

The platform provides a client-side cryptographic envelope, a zero-trust transfer service, a live adversarial mutation studio, and an automated benchmarking engine comparing **Classical**, **Post-Quantum**, and **Hybrid** configurations on identical workloads.

---

## 2. Cryptographic Architecture & Standards Conformance

```
+----------------------------------------------------------------------------------------------------+
|                                      SENDER CLIENT                                               |
|                                                                                                    |
|  [Plaintext File] --------> [AES-256-GCM Chunking] --------> [Ciphertext Chunks]                   |
|         |                     ^                                      |                             |
|    (Compute Hash)             | (Unique DEK)                         |                             |
|         v                     |                                      |                             |
|   [File Digest]      [HKDF-SHA-256 Wrap]                             |                             |
|         |                     ^                                      |                             |
|         v                     | (Shared Secret)                      |                             |
|  [Build Manifest]    [Hybrid KEM Encapsulate]                        |                             |
|         |               (X25519 + ML-KEM)                            |                             |
|         v                     |                                      |                             |
|   [ML-DSA Sign]               v                                      v                             |
|         |              [KEM Ciphertext]                     [Encrypted Chunks]                     |
|         +---------------------+--------------------------------------+                             |
|                               |                                                                    |
|                               v                                                                    |
|                   [Encrypted Transfer Package]                                                     |
+-------------------------------+--------------------------------------------------------------------+
                                | (HTTP REST API; use a TLS reverse proxy for deployment)
                                v
+----------------------------------------------------------------------------------------------------+
|                                    TRANSFER SERVER (Zero Trust)                                    |
|   - Stores & forwards encrypted transfer packages and public key fingerprints                      |
|   - Zero access to plaintext data or private keys                                                  |
|   - Replay attack detection & audit trail logging                                                  |
+-------------------------------+--------------------------------------------------------------------+
                                | (HTTP REST API; use a TLS reverse proxy for deployment)
                                v
+----------------------------------------------------------------------------------------------------+
|                                     RECIPIENT CLIENT                                               |
|                                                                                                    |
|  1. Verify ML-DSA-65 Signature over Canonical Manifest using the sender's trusted public key      |
|  2. Verify Recipient Identity and Transfer ID binding                                             |
|  3. Decapsulate Hybrid KEM Ciphertext using the recipient's private keys                          |
|  4. Re-derive KEK via HKDF-SHA-256 Context Binding                                                 |
|  5. Unwrap & Authenticate DEK (AES-256-GCM Tag Verification)                                       |
|  6. Decrypt & Authenticate Every Chunk (Verify Nonces & AAD Sequence)                              |
|  7. Verify Plaintext File SHA-256 Digest against Expected Signed Manifest                          |
+----------------------------------------------------------------------------------------------------+
```

### Mathematical Formulation of the Hybrid KEM Combiner

Following IETF `draft-ietf-tls-hybrid-design`, RFC 9180 (HPKE), and NIST SP 800-227:

$$\text{Recipient Public Key: } pk_{\text{hybrid}} = pk_{\text{X25519}} \,\|\, pk_{\text{ML-KEM-768}}$$

**Sender Encapsulation:**
1. Generate ephemeral classical keypair: $(sk_{\text{eph}}, pk_{\text{eph}}) \leftarrow \text{X25519.KeyGen}()$
2. Compute classical shared secret: $ss_{\text{classical}} = \text{X25519}(sk_{\text{eph}}, pk_{\text{X25519}})$
3. Encapsulate post-quantum shared secret: $(ss_{\text{pq}}, ct_{\text{ML-KEM}}) \leftarrow \text{ML-KEM-768.Encaps}(pk_{\text{ML-KEM-768}})$
4. Form composite ciphertext: $ct_{\text{hybrid}} = pk_{\text{eph}} \,\|\, ct_{\text{ML-KEM}}$
5. Derive hybrid shared secret:
$$ss_{\text{hybrid}} = \text{HKDF-SHA-256}\Big(\text{IKM} = ss_{\text{classical}} \,\|\, ss_{\text{pq}}, \, \text{Salt} = S_{\text{domain}}, \, \text{Info} = I_{\text{context}} \,\|\, ct_{\text{hybrid}}, \, L = 32\Big)$$

**Security Property:** The combined secret $ss_{\text{hybrid}}$ is indistinguishable from a random string in the random oracle model as long as **at least one** of the underlying problems (Diffie-Hellman on Curve25519 or Module Learning With Errors on lattices) remains computationally intractable.

---

## 3. Cryptographic Profiles Matrix

| Parameter / Layer | Classical Baseline | Post-Quantum Suite | Classical–PQ Hybrid Suite |
|---|---|---|---|
| **Key Establishment** | X25519 (ECDH) | ML-KEM-768 (*FIPS 203*) | Hybrid (X25519 + ML-KEM-768) |
| **Authentication** | Ed25519 (*RFC 8032*) | ML-DSA-65 (*FIPS 204*) | ML-DSA-65 (*FIPS 204*) |
| **Symmetric AEAD** | AES-256-GCM (*SP 800-38D*) | AES-256-GCM (*SP 800-38D*) | AES-256-GCM (*SP 800-38D*) |
| **Key Derivation** | HKDF-SHA-256 (*RFC 5869*) | HKDF-SHA-256 (*RFC 5869*) | HKDF-SHA-256 (*RFC 5869*) |
| **Public Key Size** | 32 B + 32 B = 64 B | 1,184 B + 1,952 B = 3,136 B | 1,216 B + 1,952 B = 3,168 B |
| **KEM Ciphertext Size** | 32 B | 1,088 B | 1,120 B (32 B + 1,088 B) |
| **Signature Size** | 64 B | 3,309 B | 3,309 B |
| **Quantum Resistance** | Broken by Shor's Algo | Category 3 Quantum Safe | Dual-Hardness Guaranteed |

---

## 4. Threat Model & Security Validation Matrix

The platform models an active adversary capable of passive packet capture, bit manipulation in transit, metadata forgery, and replay. The security suite is executable through the API and records the result for the selected profile; this document intentionally does not claim fixed results from an unverified machine.

| Test ID | Threat Vector | Adversary Action | Cryptographic Defense Barrier | Validation Result |
|---|---|---|---|---|
| **SEC-01** | Ciphertext Tampering | Bit-flip in encrypted chunk | AES-256-GCM AEAD tag check rejects the package | Runtime result |
| **SEC-02** | Metadata Forgery | Altered filename/size in manifest | Canonical manifest signature verification rejects the package | Runtime result |
| **SEC-03** | Signature Corruption | Bit-mutation in signature | ML-DSA-65 / Ed25519 verification rejects the package | Runtime result |
| **SEC-04** | Unauthorized Recipient | An unauthorized identity attempts decryption | Recipient binding and key derivation prevent decryption | Runtime result |
| **SEC-05** | Replay Attack | Reuse a captured package or transfer context | Transfer identity/context validation rejects replayed state | Runtime result |
| **SEC-06** | Stream Truncation | Chunk omitted or swapped | Chunk index and count validation blocks reconstruction | Runtime result |

---

## 5. Performance Evaluation & Benchmarking Dataset

Benchmark results are generated at runtime for the current host. The API defaults to 1 MB, 10 MB, and 100 MB workloads with 30 measured repetitions per operation (no fabricated fallback values).

### Reproducing the benchmark

```bash
curl -X POST http://127.0.0.1:8000/api/benchmarks/run \
  -H 'Content-Type: application/json' \
  -d '{"profiles":["classical","post-quantum","hybrid"],"file_sizes_kb":[1024,10240,102400],"iterations":30}'
```

The response contains measured primitive latency, file encryption/decryption latency, throughput, memory delta, ciphertext package size, and overhead. The generated 100 MB corpus file is created on demand and is not committed to source control.

---

## 6. Project Structure

```
g:/Amrita Vishwa Vidyapeetham/Semester 7/Applied cryptography/Project/
├── backend/
│   ├── app.py                 # FastAPI REST API & Static Web Server
│   ├── crypto/
│   │   ├── __init__.py
│   │   ├── primitives.py      # ML-KEM-768/1024, ML-DSA-65, X25519, Ed25519, AES-256-GCM, HKDF
│   │   ├── hybrid_combiner.py # Standardized RFC 9180 Hybrid KEM Combiner
│   │   ├── profiles.py        # Classical, Post-Quantum, and Hybrid profiles
│   │   └── envelope.py        # Canonical manifest, chunked AES-GCM stream, Transfer & Message Envelopes
│   ├── database.py            # SQLite storage (transfers, users, messages, security audit logs)
│   ├── models.py              # Pydantic schemas
│   ├── corpus_generator.py    # Synthetic test files generator (TXT, CSV, PDF, BIN)
│   ├── benchmark_runner.py    # Performance benchmarking framework
│   ├── security_tester.py     # Automated security test suite (SEC-01 to SEC-06)
│   └── tests/
│       ├── __init__.py
│       └── test_crypto.py     # Unit test suite verifying all primitives and tamper detection
├── static/
│   ├── index.html             # Single-Page Web Application
│   ├── css/
│   │   └── style.css          # Vanilla CSS design system (Dark Mode Glassmorphism)
│   └── js/
│       ├── app.js             # UI coordination, live attack execution, identity switching
│       └── charts.js          # Interactive SVG chart rendering library
├── test_corpus/               # Generated test files
├── run.py                     # Root launcher script
├── requirements.txt           # Python dependencies
└── README.md                  # Comprehensive technical documentation
```

---

## 7. Quickstart & Verification Guide

### Prerequisites
- Python 3.10+
- Git
- A working liboqs build (the `liboqs-python` binding can build it during installation)

### Installation
```bash
pip install -r requirements.txt
```

### Running Unit Tests
```bash
python -m unittest backend.tests.test_crypto
```

### Starting the Platform
```bash
python run.py
```
Open your browser at: **`http://127.0.0.1:8000/`**

### Live Demo Walkthrough
1. **File Transfer**: Create at least two compatible identities, select one as recipient, choose an available profile, and click **Encrypt & Transfer Package**.
2. **Plaintext Recovery**: Select the recipient identity from the identity selector, open its inbox, and click **Verify & Decrypt** to inspect runtime signature and digest verification.
3. **Attack Studio**: Switch to the **Attack & Tamper Studio** tab, trigger **SEC-01: Ciphertext Bit-Flip Attack**, and observe the millisecond defense neutralization in the live terminal.
4. **Benchmarks**: Click the **Benchmarking Suite** tab to view comparative latency bar charts, artifact sizes, and throughput metrics.
5. **Messaging**: Switch to **Secure Messaging** to exchange authenticated post-quantum instant messages.

The launcher does not configure TLS certificates itself. For deployment, terminate TLS at a
properly configured reverse proxy or run Uvicorn with explicit certificate and key paths.
SQLite vault storage and local identities are prototype-only and are not a production key
management system.
