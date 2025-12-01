# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

from __future__ import annotations

import typing

from cryptography.hazmat.bindings._rust import x509 as rust_x509
from cryptography.x509.general_name import DNSName, IPAddress
from cryptography.utils import timeout as timeout_decorator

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
PolicyBuilder = rust_x509.PolicyBuilder
Policy = rust_x509.Policy
ExtensionPolicy = rust_x509.ExtensionPolicy
Criticality = rust_x509.Criticality
VerificationError = rust_x509.VerificationError


class ClientVerifier:
    def __init__(self, inner: rust_x509.ClientVerifier):
        self._inner = inner

    @property
    def policy(self) -> Policy:
        return self._inner.policy

    @property
    def store(self) -> Store:
        return self._inner.store

    def verify(
        self,
        leaf: "x509.Certificate",
        intermediates: list["x509.Certificate"],
        timeout: float | None = None,
    ) -> VerifiedClient:
        @timeout_decorator(operation_type="X.509 client certificate verification", timeout_seconds=timeout)
        def _verify():
            return self._inner.verify(leaf, intermediates)

        return _verify()


class ServerVerifier:
    def __init__(self, inner: rust_x509.ServerVerifier):
        self._inner = inner

    @property
    def policy(self) -> Policy:
        return self._inner.policy

    @property
    def store(self) -> Store:
        return self._inner.store

    def verify(
        self,
        leaf: "x509.Certificate",
        intermediates: list["x509.Certificate"],
        timeout: float | None = None,
    ) -> list["x509.Certificate"]:
        @timeout_decorator(operation_type="X.509 server certificate verification", timeout_seconds=timeout)
        def _verify():
            return self._inner.verify(leaf, intermediates)

        return _verify()


# Monkey patch the PolicyBuilder to return our wrapped verifiers
original_client_verifier = rust_x509.PolicyBuilder.client_verifier
original_server_verifier = rust_x509.PolicyBuilder.server_verifier

def wrapped_client_verifier(self, *args, **kwargs):
    inner = original_client_verifier(self, *args, **kwargs)
    return ClientVerifier(inner)

def wrapped_server_verifier(self, *args, **kwargs):
    inner = original_server_verifier(self, *args, **kwargs)
    return ServerVerifier(inner)

rust_x509.PolicyBuilder.client_verifier = wrapped_client_verifier
rust_x509.PolicyBuilder.server_verifier = wrapped_server_verifier
