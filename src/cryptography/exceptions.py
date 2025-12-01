# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

from __future__ import annotations

import typing

from cryptography.hazmat.bindings._rust import exceptions as rust_exceptions

if typing.TYPE_CHECKING:
    from cryptography.hazmat.bindings._rust import openssl as rust_openssl

_Reasons = rust_exceptions._Reasons


class CryptographyTimeoutError(TimeoutError):
    def __init__(self, message: str, operation_type: str, elapsed: float) -> None:
        super().__init__(message)
        self.operation_type = operation_type
        self.elapsed = elapsed
        self.context: dict[str, typing.Any] = {}


class _WithContextMixin:
    def __init__(self) -> None:
        self.context: dict[str, typing.Any] = {}


class UnsupportedAlgorithm(_WithContextMixin, Exception):
    def __init__(self, message: str, reason: _Reasons | None = None) -> None:
        super().__init__()
        super(Exception, self).__init__(message)
        self._reason = reason


class AlreadyFinalized(_WithContextMixin, Exception):
    pass


class AlreadyUpdated(_WithContextMixin, Exception):
    pass


class NotYetFinalized(_WithContextMixin, Exception):
    pass


class InvalidTag(_WithContextMixin, Exception):
    pass


class InvalidSignature(_WithContextMixin, Exception):
    pass


class InternalError(Exception):
    def __init__(
        self, msg: str, err_code: list[rust_openssl.OpenSSLError]
    ) -> None:
        super().__init__(msg)
        self.err_code = err_code


class InvalidKey(_WithContextMixin, Exception):
    pass


def add_exception_context(
    exc: Exception,
    context: dict[str, typing.Any]
) -> Exception:
    """
    Adds context information to an exception if it supports the context attribute.
    """
    if hasattr(exc, "context"):
        exc.context.update(context)
    return exc
