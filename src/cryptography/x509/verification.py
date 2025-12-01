# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

from __future__ import annotations

import typing
from typing import Optional, Union, Sequence

from cryptography.hazmat.bindings._rust import x509 as rust_x509
from cryptography.x509.general_name import DNSName, IPAddress
from cryptography.x509.base import Certificate
from cryptography.utils.timeout import timeout
from cryptography.exceptions import add_exception_context, CryptographyTimeoutError
from cryptography.config import config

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
_OriginalClientVerifier = rust_x509.ClientVerifier
_OriginalServerVerifier = rust_x509.ServerVerifier
PolicyBuilder = rust_x509.PolicyBuilder
Policy = rust_x509.Policy
ExtensionPolicy = rust_x509.ExtensionPolicy
Criticality = rust_x509.Criticality
VerificationError = rust_x509.VerificationError




class ClientVerifier:
    def __init__(self, inner: _OriginalClientVerifier):
        self._inner = inner

    def verify(
        self,
        leaf_cert: Certificate,
        untrusted_intermediates: Sequence[Certificate],
        *, timeout: Optional[float] = None,
    ) -> VerifiedClient:
        """
        Verify a client certificate chain.

        :param leaf_cert: The client leaf certificate to verify.
        :param untrusted_intermediates: Intermediate certificates to use during chain building.
        :param timeout: Maximum time in seconds to allow for verification. Defaults to the global default timeout or CRYPTOGRAPHY_DEFAULT_TIMEOUT environment variable.
        :return: VerifiedClient object containing the verified chain.
        :raises CryptographyTimeoutError: If verification exceeds the specified timeout.
        :raises VerificationError: If verification fails for any reason.
        """
        @timeout(timeout=timeout, operation_type="x509_client_verification")
        def _verify():
            try:
                result = self._inner.verify(leaf_cert, untrusted_intermediates)
                return result
            except Exception as e:
                context = {
                    "operation": "x509 client certificate chain verification",
                    "leaf_cert_subject": leaf_cert.subject.rfc4514_string(),
                    "intermediate_count": len(untrusted_intermediates),
                }
                add_exception_context(e, context)
                raise

        return _verify()


class ServerVerifier:
    def __init__(self, inner: _OriginalServerVerifier):
        self._inner = inner

    def verify(
        self,
        leaf_cert: Certificate,
        untrusted_intermediates: Sequence[Certificate],
        *, timeout: Optional[float] = None,
    ) -> None:
        """
        Verify a server certificate chain.

        :param leaf_cert: The server leaf certificate to verify.
        :param untrusted_intermediates: Intermediate certificates to use during chain building.
        :param timeout: Maximum time in seconds to allow for verification. Defaults to the global default timeout or CRYPTOGRAPHY_DEFAULT_TIMEOUT environment variable.
        :raises CryptographyTimeoutError: If verification exceeds the specified timeout.
        :raises VerificationError: If verification fails for any reason.
        """
        @timeout(timeout=timeout, operation_type="x509_server_verification")
        def _verify():
            try:
                self._inner.verify(leaf_cert, untrusted_intermediates)
            except Exception as e:
                context = {
                    "operation": "x509 server certificate chain verification",
                    "leaf_cert_subject": leaf_cert.subject.rfc4514_string(),
                    "intermediate_count": len(untrusted_intermediates),
                }
                add_exception_context(e, context)
                raise

        _verify()


# Monkey patch the PolicyBuilder to return our wrapped verifiers
original_build_client_verifier = PolicyBuilder.build_client_verifier
original_build_server_verifier = PolicyBuilder.build_server_verifier

def wrapped_build_client_verifier(self) -> ClientVerifier:
    inner = original_build_client_verifier(self)
    return ClientVerifier(inner)

def wrapped_build_server_verifier(self, subject: Subject) -> ServerVerifier:
    inner = original_build_server_verifier(self, subject)
    return ServerVerifier(inner)

PolicyBuilder.build_client_verifier = wrapped_build_client_verifier
PolicyBuilder.build_server_verifier = wrapped_build_server_verifier
