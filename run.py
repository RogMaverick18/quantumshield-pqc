"""
QuantumShield Platform Launcher
===============================
Starts the QuantumShield server on http://127.0.0.1:8000
"""

import sys
import socket
import uvicorn
from pathlib import Path

# Add project root to sys.path
ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from backend.database import init_db
from backend.corpus_generator import ensure_corpus
from backend.app import seed_demo_identities


def get_port(default_port=8000) -> int:
    for arg in sys.argv[1:]:
        if arg.startswith("--port="):
            return int(arg.split("=")[1])
        elif arg.isdigit():
            return int(arg)
    # Check if default_port is free
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        if s.connect_ex(('127.0.0.1', default_port)) == 0:
            print(f"[Notice] Port {default_port} is already in use by another process. Falling back to port 8080.")
            return 8080
    return default_port


def main():
    port = get_port(8000)
    print("==================================================================")
    print("  QUANTUMSHIELD: Hybrid Post-Quantum Secure File Sharing Platform")
    print("  Standards: NIST FIPS 203 (ML-KEM-768), NIST FIPS 204 (ML-DSA-65)")
    print("  Hybrid: RFC 9180 / IETF X25519 + ML-KEM-768 | AEAD: AES-256-GCM")
    print("==================================================================")
    
    print("[1/3] Initializing SQLite database...")
    init_db()

    print("[2/3] Generating synthetic demo corpus...")
    ensure_corpus()

    print("[3/3] Seeding demo cryptographic identities (Alice, Bob, Eve)...")
    seed_demo_identities()

    print(f"\nStarting QuantumShield server on http://127.0.0.1:{port} ...")
    uvicorn.run("backend.app:app", host="127.0.0.1", port=port, reload=False, log_level="info")


if __name__ == "__main__":
    main()
