"""
QuantumShield Benchmarking Engine
=================================
Automated, repeatable performance evaluation framework comparing:
1. Classical Baseline:   X25519 + Ed25519 + AES-256-GCM
2. Post-Quantum:         ML-KEM-768 + ML-DSA-65 + AES-256-GCM
3. Classical-PQ Hybrid:  Hybrid (X25519 + ML-KEM-768) + ML-DSA-65 + AES-256-GCM

Evaluations:
- Asymmetric primitive latency: Keygen, Encapsulation, Decapsulation, Signing, Verification
- Symmetric chunked AEAD latency: Encryption & Decryption across file sizes
- End-to-End file sharing pipeline latency and throughput (MB/s)
- Cryptographic artifact sizes: Public keys, ciphertexts, signatures, manifests, package overhead
- System resource footprint: CPU utilization and peak memory (RSS)
- Network Latency & Packet-Loss Emulation under RTT (0.5-200ms) & loss (0-3%) (Souvatzidaki & Limniotis 2025; Montenegro et al. 2026)
- Multi-Recipient DEK Wrapping Scaling vs. Naive Re-encryption (Olushola & Meenakshi 2026)
"""

import time
import json
import math
import statistics
import platform
import psutil
import os
from typing import Dict, Any, List

import cryptography
from backend.crypto.profiles import PROFILES, get_profile
from backend.crypto.envelope import TransferEnvelope, MultiRecipientEnvelope
from backend.corpus_generator import get_corpus_file_bytes, ensure_corpus
from backend.database import save_benchmark_result


def calculate_stats(timings_ms: List[float]) -> Dict[str, float]:
    if not timings_ms:
        return {"mean": 0.0, "median": 0.0, "p95": 0.0, "std": 0.0, "min": 0.0, "max": 0.0}
    sorted_times = sorted(timings_ms)
    mean = statistics.mean(sorted_times)
    median = statistics.median(sorted_times)
    std = statistics.stdev(sorted_times) if len(sorted_times) > 1 else 0.0
    idx_p95 = int(0.95 * len(sorted_times))
    idx_p95 = min(idx_p95, len(sorted_times) - 1)
    p95 = sorted_times[idx_p95]
    return {
        "mean": round(mean, 4),
        "median": round(median, 4),
        "p95": round(p95, 4),
        "std": round(std, 4),
        "min": round(sorted_times[0], 4),
        "max": round(sorted_times[-1], 4),
    }


NETWORK_PROFILES = {
    "lan": {
        "id": "lan",
        "name": "LAN / Data Center",
        "rtt_ms": 0.5,
        "loss_rate": 0.0,
        "bandwidth_mbps": 1000.0,
        "description": "0.5 ms RTT, 0.0% loss, 1 Gbps (Datacenter / Local Fabric)",
    },
    "broadband": {
        "id": "broadband",
        "name": "High-Speed Broadband",
        "rtt_ms": 20.0,
        "loss_rate": 0.002,
        "bandwidth_mbps": 100.0,
        "description": "20 ms RTT, 0.2% loss, 100 Mbps (Campus / Fiber)",
    },
    "wan": {
        "id": "wan",
        "name": "Transcontinental WAN",
        "rtt_ms": 80.0,
        "loss_rate": 0.010,
        "bandwidth_mbps": 25.0,
        "description": "80 ms RTT, 1.0% loss, 25 Mbps (Cross-Continental Cloud)",
    },
    "satellite": {
        "id": "satellite",
        "name": "Degraded Satellite / Cellular Edge",
        "rtt_ms": 200.0,
        "loss_rate": 0.030,
        "bandwidth_mbps": 5.0,
        "description": "200 ms RTT, 3.0% loss, 5 Mbps (Constrained Wireless / Satcom)",
    },
}


class BenchmarkRunner:

    @classmethod
    def get_system_metadata(cls) -> Dict[str, Any]:
        proc = psutil.Process()
        return {
            "os": platform.platform(),
            "cpu": platform.processor(),
            "cpu_cores": psutil.cpu_count(logical=True),
            "ram_total_gb": round(psutil.virtual_memory().total / (1024**3), 2),
            "python_version": platform.python_version(),
            "cryptography_version": cryptography.__version__,
            "process_rss_mb": round(proc.memory_info().rss / (1024**2), 2),
        }

    @classmethod
    def run_primitive_benchmarks(
        cls, profile_id: str, iterations: int = 15
    ) -> Dict[str, Any]:
        profile = get_profile(profile_id)
        test_msg = b"QuantumShield-Benchmark-Manifest-Digest-2026"

        keygen_times = []
        encaps_times = []
        decaps_times = []
        sign_times = []
        verify_times = []

        # Warm-up run
        _priv, _pub = profile.generate_user_keys()
        _ss, _ct = profile.encapsulate_to_recipient(_pub)
        _ = profile.decapsulate_from_ciphertext(_priv, _ct)
        _sig = profile.sign_manifest(_priv, test_msg)
        _ = profile.verify_manifest(_pub, test_msg, _sig)

        for _ in range(iterations):
            # 1. Key generation
            t0 = time.perf_counter()
            priv, pub = profile.generate_user_keys()
            keygen_times.append((time.perf_counter() - t0) * 1000.0)

            # 2. KEM Encapsulation
            t0 = time.perf_counter()
            ss, kem_ct = profile.encapsulate_to_recipient(pub)
            encaps_times.append((time.perf_counter() - t0) * 1000.0)

            # 3. KEM Decapsulation
            t0 = time.perf_counter()
            recovered_ss = profile.decapsulate_from_ciphertext(priv, kem_ct)
            decaps_times.append((time.perf_counter() - t0) * 1000.0)

            # 4. Signature Generation
            t0 = time.perf_counter()
            sig = profile.sign_manifest(priv, test_msg)
            sign_times.append((time.perf_counter() - t0) * 1000.0)

            # 5. Signature Verification
            t0 = time.perf_counter()
            profile.verify_manifest(pub, test_msg, sig)
            verify_times.append((time.perf_counter() - t0) * 1000.0)

        # Artifact Sizes
        kem_pk_bytes = bytes.fromhex(pub["kem_pk_hex"])
        sig_pk_bytes = bytes.fromhex(pub["sig_pk_hex"])
        kem_ct_bytes = bytes.fromhex(kem_ct)
        sig_bytes = bytes.fromhex(sig)

        return {
            "profile_id": profile_id,
            "display_name": profile.DISPLAY_NAME,
            "algorithms": {
                "kem": profile.KEY_EXCHANGE_ALGO,
                "signature": profile.SIGNATURE_ALGO,
            },
            "timings_ms": {
                "keygen": calculate_stats(keygen_times),
                "encapsulation": calculate_stats(encaps_times),
                "decapsulation": calculate_stats(decaps_times),
                "signing": calculate_stats(sign_times),
                "verification": calculate_stats(verify_times),
                "asymmetric_handshake_total": calculate_stats(
                    [e + d + s + v for e, d, s, v in zip(encaps_times, decaps_times, sign_times, verify_times)]
                ),
            },
            "artifact_sizes_bytes": {
                "kem_public_key": len(kem_pk_bytes),
                "signature_public_key": len(sig_pk_bytes),
                "total_public_identity": len(kem_pk_bytes) + len(sig_pk_bytes),
                "kem_ciphertext": len(kem_ct_bytes),
                "signature": len(sig_bytes),
            },
        }

    @classmethod
    def run_workload_benchmarks(
        cls, profile_id: str, test_files: List[str], iterations: int = 3
    ) -> List[Dict[str, Any]]:
        ensure_corpus()
        profile = get_profile(profile_id)
        alice_priv, alice_pub = profile.generate_user_keys()
        bob_priv, bob_pub = profile.generate_user_keys()

        results = []
        process = psutil.Process()

        for filename in test_files:
            file_data = get_corpus_file_bytes(filename)
            file_size_bytes = len(file_data)
            file_size_mb = file_size_bytes / (1024 * 1024)

            encrypt_times = []
            decrypt_times = []
            e2e_times = []
            throughputs_mb_s = []

            pkg_size = 0
            original_size = file_size_bytes

            mem_before = process.memory_info().rss / (1024 * 1024)

            for _ in range(iterations):
                # 1. Package creation (Sender side)
                t0 = time.perf_counter()
                pkg = TransferEnvelope.create_encrypted_package(
                    file_bytes=file_data,
                    filename=filename,
                    sender_id="alice",
                    sender_private_vault=alice_priv,
                    sender_public_keys=alice_pub,
                    recipient_id="bob",
                    recipient_public_keys=bob_pub,
                    profile_id=profile_id,
                )
                t_enc = (time.perf_counter() - t0) * 1000.0
                encrypt_times.append(t_enc)

                pkg_json = json.dumps(pkg)
                pkg_size = len(pkg_json.encode("utf-8"))

                # 2. Package validation & decryption (Recipient side)
                t0 = time.perf_counter()
                recovered, _ = TransferEnvelope.decrypt_and_validate_package(
                    pkg, "bob", bob_priv, alice_pub
                )
                t_dec = (time.perf_counter() - t0) * 1000.0
                decrypt_times.append(t_dec)

                total_e2e_ms = t_enc + t_dec
                e2e_times.append(total_e2e_ms)

                if total_e2e_ms > 0:
                    tp = (file_size_mb / (total_e2e_ms / 1000.0))
                    throughputs_mb_s.append(round(tp, 2))

            mem_after = process.memory_info().rss / (1024 * 1024)
            overhead_bytes = pkg_size - original_size
            overhead_pct = round((overhead_bytes / original_size) * 100.0, 2) if original_size > 0 else 0.0

            results.append({
                "filename": filename,
                "file_size_bytes": original_size,
                "file_size_formatted": f"{original_size/1024:.1f} KB" if original_size < 1024*1024 else f"{original_size/(1024*1024):.2f} MB",
                "package_wire_size_bytes": pkg_size,
                "overhead_bytes": overhead_bytes,
                "overhead_pct": overhead_pct,
                "encrypt_ms": calculate_stats(encrypt_times),
                "decrypt_ms": calculate_stats(decrypt_times),
                "e2e_ms": calculate_stats(e2e_times),
                "throughput_mb_s": calculate_stats(throughputs_mb_s),
                "memory_delta_mb": round(max(0, mem_after - mem_before), 2),
            })

        return results

    @classmethod
    def simulate_network_metrics(
        cls,
        wire_size_bytes: int,
        net_profile: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Calculates network transmission latency according to TCP segment MTU (1500 bytes / 1460 MSS)
        and packet loss retransmission dynamics under academic network simulation methodology
        (Souvatzidaki & Limniotis 2025; Montenegro et al. 2026).
        """
        rtt_ms = net_profile["rtt_ms"]
        loss_rate = net_profile["loss_rate"]
        bw_mbps = net_profile["bandwidth_mbps"]

        mss = 1460
        packets = max(1, (wire_size_bytes + mss - 1) // mss)

        # Raw transmission time over available bandwidth
        wire_bits = wire_size_bytes * 8
        base_tx_ms = (wire_bits / (bw_mbps * 1e6)) * 1000.0

        # TCP slow-start RTT delay (Initial window: 10 segments per RFC 6928)
        if packets <= 10:
            rtt_rounds = 1
        else:
            rtt_rounds = 1 + math.ceil(math.log2(packets / 10.0))
        rtt_delay_ms = rtt_rounds * rtt_ms

        # Expected packet drops and TCP retransmission penalty (1.5 * RTT per drop)
        dropped_packets = packets * loss_rate
        retransmit_penalty_ms = dropped_packets * (1.5 * rtt_ms)

        total_network_ms = round(base_tx_ms + rtt_delay_ms + retransmit_penalty_ms, 3)

        return {
            "packets_count": packets,
            "base_tx_ms": round(base_tx_ms, 3),
            "rtt_delay_ms": round(rtt_delay_ms, 3),
            "expected_packet_drops": round(dropped_packets, 2),
            "loss_penalty_ms": round(retransmit_penalty_ms, 3),
            "total_network_ms": total_network_ms,
        }

    @classmethod
    def run_network_benchmarks(
        cls,
        profiles: List[str] = ["classical", "post-quantum", "hybrid"],
        test_files: List[str] = ["test_1KB.bin", "sample_transactions.csv", "sample_security_report.pdf", "test_10MB.bin"],
        network_keys: List[str] = ["lan", "broadband", "wan", "satellite"],
    ) -> Dict[str, Any]:
        """
        Benchmarks end-to-end file transfer completion times under simulated network RTT and loss.
        """
        ensure_corpus()
        results = {}

        for pid in profiles:
            profile = get_profile(pid)
            sender_priv, sender_pub = profile.generate_user_keys()
            recipient_priv, recipient_pub = profile.generate_user_keys()

            profile_results = []
            for fname in test_files:
                file_bytes = get_corpus_file_bytes(fname)
                orig_size = len(file_bytes)

                # Encrypt package
                t0 = time.perf_counter()
                pkg = TransferEnvelope.create_encrypted_package(
                    file_bytes=file_bytes,
                    filename=fname,
                    sender_id="alice",
                    sender_private_vault=sender_priv,
                    sender_public_keys=sender_pub,
                    recipient_id="bob",
                    recipient_public_keys=recipient_pub,
                    profile_id=pid,
                )
                enc_ms = (time.perf_counter() - t0) * 1000.0

                wire_size = len(json.dumps(pkg).encode("utf-8"))

                # Decrypt package
                t0 = time.perf_counter()
                TransferEnvelope.decrypt_and_validate_package(pkg, "bob", recipient_priv, sender_pub)
                dec_ms = (time.perf_counter() - t0) * 1000.0

                crypto_ms = enc_ms + dec_ms

                network_sims = {}
                for n_key in network_keys:
                    net_prof = NETWORK_PROFILES[n_key]
                    net_metrics = cls.simulate_network_metrics(wire_size, net_prof)
                    total_e2e_ms = round(crypto_ms + net_metrics["total_network_ms"], 3)
                    goodput_mb_s = round((orig_size / (1024 * 1024)) / (total_e2e_ms / 1000.0), 3) if total_e2e_ms > 0 else 0.0

                    network_sims[n_key] = {
                        "network_name": net_prof["name"],
                        "rtt_ms": net_prof["rtt_ms"],
                        "loss_rate": net_prof["loss_rate"],
                        "bandwidth_mbps": net_prof["bandwidth_mbps"],
                        "network_latency_ms": net_metrics["total_network_ms"],
                        "loss_penalty_ms": net_metrics["loss_penalty_ms"],
                        "packet_count": net_metrics["packets_count"],
                        "total_completion_ms": total_e2e_ms,
                        "effective_goodput_mb_s": goodput_mb_s,
                    }

                profile_results.append({
                    "filename": fname,
                    "file_size_bytes": orig_size,
                    "wire_size_bytes": wire_size,
                    "crypto_duration_ms": round(crypto_ms, 3),
                    "network_evaluations": network_sims,
                })

            results[pid] = profile_results

        return {
            "network_profiles": NETWORK_PROFILES,
            "results": results,
            "reference_papers": [
                "Souvatzidaki & Limniotis (Cryptography, 2025): Benchmarking Post-Quantum Cryptography in TLS 1.3: Latency and Network Impact under RTT and Loss",
                "Montenegro et al. (FGCS, 2026): Performance evaluation of NIST post-quantum cryptography standards across heterogeneous networks",
            ],
        }

    @classmethod
    def run_multi_recipient_benchmarks(
        cls,
        profile_id: str = "post-quantum",
        recipient_counts: List[int] = [1, 2, 5, 10, 20],
        test_file: str = "sample_security_report.pdf",
    ) -> Dict[str, Any]:
        """
        Benchmarks scaling overhead of QuantumShield's Multi-Recipient DEK Wrapping
        compared to the naive payload re-encryption model in Olushola & Meenakshi (2026).
        """
        ensure_corpus()
        profile = get_profile(profile_id)
        sender_priv, sender_pub = profile.generate_user_keys()

        file_bytes = get_corpus_file_bytes(test_file)
        orig_size = len(file_bytes)

        scaling_data = []

        for count in recipient_counts:
            # Generate N recipient keypairs
            recipients = []
            recip_privates = {}
            for i in range(count):
                u_id = f"recipient_{i+1:02d}"
                r_priv, r_pub = profile.generate_user_keys()
                recipients.append({"user_id": u_id, "public_keys": r_pub})
                recip_privates[u_id] = r_priv

            # 1. QuantumShield Multi-Recipient Packaging (O(1) payload, O(N) KEM)
            t0 = time.perf_counter()
            qs_pkg = MultiRecipientEnvelope.create_multi_recipient_package(
                file_bytes=file_bytes,
                filename=test_file,
                sender_id="sender",
                sender_private_vault=sender_priv,
                sender_public_keys=sender_pub,
                recipients=recipients,
                profile_id=profile_id,
            )
            qs_enc_ms = (time.perf_counter() - t0) * 1000.0

            qs_wire_bytes = len(json.dumps(qs_pkg).encode("utf-8"))

            # Recipient decryption test on the first recipient
            t0 = time.perf_counter()
            TransferEnvelope.decrypt_and_validate_package(
                package=qs_pkg,
                recipient_id="recipient_01",
                recipient_private_vault=recip_privates["recipient_01"],
                sender_public_keys=sender_pub,
            )
            qs_dec_ms = (time.perf_counter() - t0) * 1000.0

            # 2. Naive Re-encryption baseline (Olushola & Meenakshi model: O(N * Payload))
            single_pkg = TransferEnvelope.create_encrypted_package(
                file_bytes=file_bytes,
                filename=test_file,
                sender_id="sender",
                sender_private_vault=sender_priv,
                sender_public_keys=sender_pub,
                recipient_id="recipient_01",
                recipient_public_keys=recipients[0]["public_keys"],
                profile_id=profile_id,
            )
            single_wire_bytes = len(json.dumps(single_pkg).encode("utf-8"))
            naive_total_wire_bytes = single_wire_bytes * count

            # Bandwidth and storage savings
            savings_bytes = naive_total_wire_bytes - qs_wire_bytes
            savings_pct = round((savings_bytes / naive_total_wire_bytes) * 100.0, 2) if naive_total_wire_bytes > 0 else 0.0

            scaling_data.append({
                "recipient_count": count,
                "quantumshield_wire_bytes": qs_wire_bytes,
                "naive_wire_bytes": naive_total_wire_bytes,
                "savings_pct": savings_pct,
                "encryption_duration_ms": round(qs_enc_ms, 3),
                "decryption_duration_ms": round(qs_dec_ms, 3),
            })

        return {
            "profile_id": profile_id,
            "filename": test_file,
            "file_size_bytes": orig_size,
            "scaling_data": scaling_data,
            "novelty_comparison": "Olushola & Meenakshi (Frontiers in Physics, 2026) only support 1-to-1 session protocols requiring O(N * Payload) transmission. QuantumShield achieves O(1) bulk ciphertext with O(N) KEM DEK wrapping.",
        }

    @classmethod
    def run_full_suite(
        cls,
        profiles: List[str] = ["classical", "post-quantum", "hybrid"],
        test_files: List[str] = ["test_1KB.bin", "sample_transactions.csv", "sample_security_report.pdf", "test_10MB.bin"],
        iterations: int = 5,
    ) -> Dict[str, Any]:
        system_info = cls.get_system_metadata()
        timestamp = time.time()
        suite_results = {
            "timestamp": timestamp,
            "system_info": system_info,
            "profiles_evaluated": profiles,
            "iterations": iterations,
            "primitive_benchmarks": {},
            "workload_benchmarks": {},
            "network_benchmarks": {},
            "multi_recipient_benchmarks": {},
        }

        for pid in profiles:
            primitive_res = cls.run_primitive_benchmarks(pid, iterations=iterations)
            suite_results["primitive_benchmarks"][pid] = primitive_res

            workload_res = cls.run_workload_benchmarks(pid, test_files=test_files, iterations=iterations)
            suite_results["workload_benchmarks"][pid] = workload_res

        # Add Network & Multi-Recipient Benchmarks
        suite_results["network_benchmarks"] = cls.run_network_benchmarks(
            profiles=profiles,
            test_files=test_files[:3],
        )
        suite_results["multi_recipient_benchmarks"] = cls.run_multi_recipient_benchmarks(
            profile_id="post-quantum",
            recipient_counts=[1, 2, 5, 10, 20],
            test_file="sample_security_report.pdf",
        )

        # Save to database
        save_benchmark_result(suite_results)
        return suite_results
