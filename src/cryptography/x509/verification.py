# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

from __future__ import annotations

import typing

from cryptography.hazmat.bindings._rust import x509 as rust_x509
from cryptography.x509 import Certificate
from cryptography.x509.general_name import DNSName, IPAddress
from ...hazmat.bindings._rust import config

__all__ = [
    "ClientVerifier",
    "Criticality",
    "ExtensionPolicy",
    "Policy",
    "PolicyBuilder",
    "ServerVerifier",
    "Store",
    "Subject",
    "VerificationError",
    "VerifiedClient",
]

Store = rust_x509.Store
Subject = typing.Union[DNSName, IPAddress]
VerifiedClient = rust_x509.VerifiedClient

class ClientVerifier(rust_x509.ClientVerifier):
    @config.timeout()
    def verify(
        self,
        leaf: Certificate,
        intermediates: list[Certificate],
        timeout: float | None = None
    ) -> VerifiedClient:
        return super().verify(leaf, intermediates)

class ServerVerifier(rust_x509.ServerVerifier):
    @config.timeout()
    def verify(
        self,
        leaf: Certificate,
        intermediates: list[Certificate],
        timeout: float | None = None
    ) -> list[Certificate]:
        return super().verify(leaf, intermediates)

PolicyBuilder = rust_x509.PolicyBuilder
Policy = rust_x509.Policy
ExtensionPolicy = rust_x509.ExtensionPolicy
Criticality = rust_x509.Criticality
VerificationError = rust_x509.VerificationError
