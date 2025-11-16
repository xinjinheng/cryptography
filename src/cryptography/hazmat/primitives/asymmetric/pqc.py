# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

from __future__ import annotations

import abc
import typing
import hashlib

from cryptography import utils
from cryptography.exceptions import UnsupportedAlgorithm, InvalidKey, _Reasons
from cryptography.hazmat.bindings._rust import openssl as rust_openssl


class KyberPublicKey(metaclass=abc.ABCMeta):
    @classmethod
    def generate(cls) -> tuple[KyberPrivateKey, KyberPublicKey]:
        """
        Generates a new Kyber key pair.
        """
        from cryptography.hazmat.backends.openssl.backend import backend

        if not backend.pqc_supported():
            raise UnsupportedAlgorithm(
                "pqc is not supported by this version of OpenSSL.",
                _Reasons.UNSUPPORTED_PUBLIC_KEY_ALGORITHM,
            )

        priv_key, pub_key = rust_openssl.pqc.generate_kyber_key_pair()
        return (
            rust_openssl.pqc.KyberPrivateKey._wrap(priv_key),
            rust_openssl.pqc.KyberPublicKey._wrap(pub_key),
        )

    @classmethod
    def from_public_bytes(cls, data: bytes) -> KyberPublicKey:
        """
        Creates a Kyber public key from raw bytes.
        """
        from cryptography.hazmat.backends.openssl.backend import backend

        if not backend.pqc_supported():
            raise UnsupportedAlgorithm(
                "pqc is not supported by this version of OpenSSL.",
                _Reasons.UNSUPPORTED_PUBLIC_KEY_ALGORITHM,
            )
        
        # Verify key integrity by checking a hash
        # For now, we assume the raw key is provided without a hash
        # In a real implementation, you would add a hash during serialization
        return rust_openssl.pqc.kyber_public_key_from_bytes(data)

    @abc.abstractmethod
    def public_bytes_raw(self) -> bytes:
        """
        The raw bytes of the public key.
        """

    @abc.abstractmethod
    def encrypt(self) -> tuple[bytes, bytes]:
        """
        Encapsulates a shared secret using the public key.
        Returns (ciphertext, shared_secret)
        """


class KyberPrivateKey(metaclass=abc.ABCMeta):
    @classmethod
    def from_private_bytes(cls, data: bytes) -> KyberPrivateKey:
        """
        Creates a Kyber private key from raw bytes.
        """
        from cryptography.hazmat.backends.openssl.backend import backend

        if not backend.pqc_supported():
            raise UnsupportedAlgorithm(
                "pqc is not supported by this version of OpenSSL.",
                _Reasons.UNSUPPORTED_PUBLIC_KEY_ALGORITHM,
            )
        
        # Verify key integrity by checking a hash
        # For now, we assume the raw key is provided without a hash
        # In a real implementation, you would add a hash during serialization
        return rust_openssl.pqc.kyber_private_key_from_bytes(data)

    @abc.abstractmethod
    def private_bytes_raw(self) -> bytes:
        """
        The raw bytes of the private key.
        """

    @abc.abstractmethod
    def public_key(self) -> KyberPublicKey:
        """
        The KyberPublicKey for this private key.
        """

    @abc.abstractmethod
    def decrypt(self, ciphertext: bytes) -> bytes:
        """
        Decapsulates a shared secret using the private key.
        """


class DilithiumPublicKey(metaclass=abc.ABCMeta):
    @classmethod
    def generate(cls) -> tuple[DilithiumPrivateKey, DilithiumPublicKey]:
        """
        Generates a new Dilithium key pair.
        """
        from cryptography.hazmat.backends.openssl.backend import backend

        if not backend.pqc_supported():
            raise UnsupportedAlgorithm(
                "pqc is not supported by this version of OpenSSL.",
                _Reasons.UNSUPPORTED_PUBLIC_KEY_ALGORITHM,
            )

        priv_key, pub_key = rust_openssl.pqc.generate_dilithium_key_pair()
        return (
            rust_openssl.pqc.DilithiumPrivateKey._wrap(priv_key),
            rust_openssl.pqc.DilithiumPublicKey._wrap(pub_key),
        )

    @classmethod
    def from_public_bytes(cls, data: bytes) -> DilithiumPublicKey:
        """
        Creates a Dilithium public key from raw bytes.
        """
        from cryptography.hazmat.backends.openssl.backend import backend

        if not backend.pqc_supported():
            raise UnsupportedAlgorithm(
                "pqc is not supported by this version of OpenSSL.",
                _Reasons.UNSUPPORTED_PUBLIC_KEY_ALGORITHM,
            )
        
        # Verify key integrity by checking a hash
        # For now, we assume the raw key is provided without a hash
        # In a real implementation, you would add a hash during serialization
        return rust_openssl.pqc.dilithium_public_key_from_bytes(data)

    @abc.abstractmethod
    def public_bytes_raw(self) -> bytes:
        """
        The raw bytes of the public key.
        """

    @abc.abstractmethod
    def verify(self, signature: bytes, data: bytes) -> None:
        """
        Verifies the signature.
        """


class DilithiumPrivateKey(metaclass=abc.ABCMeta):
    @classmethod
    def from_private_bytes(cls, data: bytes) -> DilithiumPrivateKey:
        """
        Creates a Dilithium private key from raw bytes.
        """
        from cryptography.hazmat.backends.openssl.backend import backend

        if not backend.pqc_supported():
            raise UnsupportedAlgorithm(
                "pqc is not supported by this version of OpenSSL.",
                _Reasons.UNSUPPORTED_PUBLIC_KEY_ALGORITHM,
            )
        
        # Verify key integrity by checking a hash
        # For now, we assume the raw key is provided without a hash
        # In a real implementation, you would add a hash during serialization
        return rust_openssl.pqc.dilithium_private_key_from_bytes(data)

    @abc.abstractmethod
    def private_bytes_raw(self) -> bytes:
        """
        The raw bytes of the private key.
        """

    @abc.abstractmethod
    def public_key(self) -> DilithiumPublicKey:
        """
        The DilithiumPublicKey for this private key.
        """

    @abc.abstractmethod
    def sign(self, data: bytes) -> bytes:
        """
        Signs the data.
        """


# Register the Rust implementations
KyberPublicKey.register(rust_openssl.pqc.KyberPublicKey)
KyberPrivateKey.register(rust_openssl.pqc.KyberPrivateKey)
DilithiumPublicKey.register(rust_openssl.pqc.DilithiumPublicKey)
DilithiumPrivateKey.register(rust_openssl.pqc.DilithiumPrivateKey)