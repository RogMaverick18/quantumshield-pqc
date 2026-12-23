"""
QuantumShield Pydantic Data Models
==================================
Defines schemas for User Registration, Public Key Distribution,
Encrypted Transfer Packages, Encrypted Messages, and Benchmarks.
"""

from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field


class UserRegisterRequest(BaseModel):
    user_id: str = Field(..., description="Unique username / identity handle")
    display_name: str = Field(..., description="User's full name or label")
    profile: str = Field("post-quantum", description="Cryptographic profile (classical, post-quantum, hybrid)")
    public_keys: Dict[str, Any] = Field(..., description="Public keys and fingerprints")
    private_vault: Optional[Dict[str, Any]] = Field(None, description="Client-side private vault (stored locally or client-simulated)")


class UserProfileResponse(BaseModel):
    user_id: str
    display_name: str
    profile: str
    public_keys: Dict[str, Any]
    created_at: float


class TransferPackageSubmit(BaseModel):
    package_id: str
    sender_id: str
    recipient_id: str
    profile: str
    package_data: Dict[str, Any]


class EncryptedMessageSubmit(BaseModel):
    message_id: str
    sender_id: str
    recipient_id: str
    profile: str
    timestamp: float
    encrypted_payload: Dict[str, Any]


class BenchmarkRequest(BaseModel):
    profiles: List[str] = Field(default=["classical", "post-quantum", "hybrid"])
    file_sizes_kb: List[int] = Field(default=[1, 100, 1024, 10240])  # 1KB, 100KB, 1MB, 10MB
    iterations: int = Field(default=3, description="Number of repetitions per test")


class SecurityTestRunRequest(BaseModel):
    test_ids: Optional[List[str]] = Field(default=None, description="Specific security tests to run or all if None")
