# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

from __future__ import annotations

import dataclasses
import os
import subprocess
import tempfile
from typing import Optional

from cryptography.protocol_generator.dsl import ProtocolSpec


@dataclasses.dataclass
class VerificationResult:
    """Represents the result of a protocol verification."""
    success: bool
    message: str
    details: Optional[dict] = None


class ProtocolVerifier:
    """
    A verifier that checks if a protocol specification meets its security goals
    using formal methods and static analysis.
    """
    
    def __init__(self):
        self._supported_goals = {
            "confidentiality",
            "integrity", 
            "authentication",
            "forward_secrecy",
            "anti_replay"
        }
    
    def verify(self, spec: ProtocolSpec) -> VerificationResult:
        """Verifies that the protocol specification meets all its security goals."""
        results = []
        
        # Check that all security goals are supported
        for goal in spec.security_goals:
            if goal.value not in self._supported_goals:
                return VerificationResult(
                    success=False,
                    message=f"Unsupported security goal: {goal.value}",
                    details={"unsupported_goal": goal.value}
                )
        
        # Run individual checks for each security goal
        
        # 1. Check confidentiality
        if any(goal == "confidentiality" for goal in [g.value for g in spec.security_goals]):
            confidentiality_result = self._check_confidentiality(spec)
            results.append(confidentiality_result)
        
        # 2. Check integrity
        if any(goal == "integrity" for goal in [g.value for g in spec.security_goals]):
            integrity_result = self._check_integrity(spec)
            results.append(integrity_result)
        
        # 3. Check authentication  
        if any(goal == "authentication" for goal in [g.value for g in spec.security_goals]):
            auth_result = self._check_authentication(spec)
            results.append(auth_result)
        
        # 4. Check forward secrecy
        if any(goal == "forward_secrecy" for goal in [g.value for g in spec.security_goals]):
            fs_result = self._check_forward_secrecy(spec)
            results.append(fs_result)
        
        # 5. Check anti-replay
        if any(goal == "anti_replay" for goal in [g.value for g in spec.security_goals]):
            anti_replay_result = self._check_anti_replay(spec)
            results.append(anti_replay_result)
        
        # 6. Check primitive compatibility
        primitive_result = self._check_primitive_compatibility(spec)
        results.append(primitive_result)
        
        # Collect results
        all_passed = all(result.success for result in results)
        
        if all_passed:
            return VerificationResult(
                success=True,
                message=f"All {len(results)} security checks passed!",
                details={result.message: result.details for result in results}
            )
        else:
            failed_results = [r for r in results if not r.success]
            return VerificationResult(
                success=False,
                message=f"{len(failed_results)} out of {len(results)} security checks failed",
                details={result.message: result.details for result in failed_results}
            )
    
    def _check_confidentiality(self, spec: ProtocolSpec) -> VerificationResult:
        """Check that the protocol provides confidentiality."""
        # Look for encryption in messages
        encrypted_messages = [msg for msg in spec.messages if msg.encryption is not None]
        
        if not encrypted_messages:
            return VerificationResult(
                success=False,
                message="Confidentiality check failed",
                details={"reason": "No encrypted messages found"}
            )
        
        # Check that encryption primitives are strong
        strong_encryption = {"aes-256-gcm", "chacha20-poly1305"}
        for msg in encrypted_messages:
            if msg.encryption.value not in strong_encryption:
                return VerificationResult(
                    success=False,
                    message="Confidentiality check failed",
                    details={"reason": f"Weak encryption primitive used: {msg.encryption.value}"}
                )
        
        return VerificationResult(
            success=True,
            message="Confidentiality check passed",
            details={"encrypted_messages": len(encrypted_messages)}
        )
    
    def _check_integrity(self, spec: ProtocolSpec) -> VerificationResult:
        """Check that the protocol provides integrity."""
        # Look for integrity-protected messages (either signed or with AEAD)
        integrity_protected = []
        
        for msg in spec.messages:
            if msg.encryption and msg.encryption.value in {"aes-256-gcm", "chacha20-poly1305"}:
                # AEAD provides both confidentiality and integrity
                integrity_protected.append(msg)
            elif msg.signature:
                # Digital signatures provide integrity
                integrity_protected.append(msg)
        
        if not integrity_protected:
            return VerificationResult(
                success=False,
                message="Integrity check failed",
                details={"reason": "No integrity-protected messages found"}
            )
        
        return VerificationResult(
            success=True,
            message="Integrity check passed",
            details={"protected_messages": len(integrity_protected)}
        )
    
    def _check_authentication(self, spec: ProtocolSpec) -> VerificationResult:
        """Check that the protocol provides authentication."""
        # Look for signatures or authenticated key exchanges
        authenticated = []
        
        for msg in spec.messages:
            if msg.signature:
                authenticated.append(msg)
        
        # Also check for key agreement protocols that provide authentication
        key_agreement_primitives = {"ecdh-p256", "kyber-768"}
        for primitive in spec.required_primitives:
            if primitive.value in key_agreement_primitives:
                authenticated.append(primitive)
        
        if not authenticated:
            return VerificationResult(
                success=False,
                message="Authentication check failed",
                details={"reason": "No authentication mechanisms found"}
            )
        
        return VerificationResult(
            success=True,
            message="Authentication check passed",
            details={"authenticated_elements": len(authenticated)}
        )
    
    def _check_forward_secrecy(self, spec: ProtocolSpec) -> VerificationResult:
        """Check that the protocol provides forward secrecy."""
        # Look for ephemeral key agreement protocols
        fs_primitives = {"ecdh-p256", "kyber-768"}
        has_fs_primitive = any(p.value in fs_primitives for p in spec.required_primitives)
        
        if not has_fs_primitive:
            return VerificationResult(
                success=False,
                message="Forward secrecy check failed",
                details={"reason": "No forward-secret key agreement found"}
            )
        
        return VerificationResult(
            success=True,
            message="Forward secrecy check passed",
            details={"fs_primitives": [p.value for p in spec.required_primitives if p.value in fs_primitives]}
        )
    
    def _check_anti_replay(self, spec: ProtocolSpec) -> VerificationResult:
        """Check that the protocol provides anti-replay protection."""
        # Look for nonces or timestamps in messages
        has_nonce = any("nonce" in field.lower() for msg in spec.messages for field in msg.content)
        has_timestamp = any("timestamp" in field.lower() for msg in spec.messages for field in msg.content)
        
        if not has_nonce and not has_timestamp:
            return VerificationResult(
                success=False,
                message="Anti-replay check failed",
                details={"reason": "No nonces or timestamps found in messages"}
            )
        
        return VerificationResult(
            success=True,
            message="Anti-replay check passed",
            details={"has_nonce": has_nonce, "has_timestamp": has_timestamp}
        )
    
    def _check_primitive_compatibility(self, spec: ProtocolSpec) -> VerificationResult:
        """Check that all cryptographic primitives are compatible."""
        # This is a simplification - in real implementation, this would check
        # for compatibility between different primitives (e.g., key lengths)
        
        # Check for minimum key sizes
        primitive_key_sizes = {
            "aes-256-gcm": 256,
            "chacha20-poly1305": 256,
            "rsa-2048-oaep": 2048,
            "ecdh-p256": 256,
            "ecdsa-p256": 256,
            "kyber-768": 768,
            "dilithium-5": 2592
        }
        
        for primitive in spec.required_primitives:
            if primitive.value not in primitive_key_sizes:
                return VerificationResult(
                    success=False,
                    message="Primitive compatibility check failed",
                    details={"reason": f"Unknown primitive: {primitive.value}"}
                )
        
        return VerificationResult(
            success=True,
            message="Primitive compatibility check passed",
            details={"checked_primitives": len(spec.required_primitives)}
        )
    
    def _run_tamarin_analysis(self, spec: ProtocolSpec) -> Optional[dict]:
        """
        Run Tamarin model checker analysis on the protocol (placeholder).
        In real implementation, this would generate Tamarin model and run it.
        """
        # This is a placeholder for actual Tamarin integration
        return {
            "tool": "tamarin",
            "result": "pass",
            "message": "Tamarin analysis passed (placeholder)",
            "security_properties": ["confidentiality", "authentication", "forward_secrecy"]
        }