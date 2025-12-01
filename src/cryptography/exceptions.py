# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.


class AlreadyFinalized(Exception):
    def __init__(self, *args, **kwargs):
        self.context = kwargs.pop('context', None)
        super().__init__(*args, **kwargs)


class AlreadyUpdated(Exception):
    def __init__(self, *args, **kwargs):
        self.context = kwargs.pop('context', None)
        super().__init__(*args, **kwargs)


class InvalidTag(Exception):
    def __init__(self, *args, **kwargs):
        self.context = kwargs.pop('context', None)
        super().__init__(*args, **kwargs)


class UnsupportedAlgorithm(Exception):
    def __init__(self, *args, **kwargs):
        self.context = kwargs.pop('context', None)
        super().__init__(*args, **kwargs)


class InvalidSignature(Exception):
    def __init__(self, *args, **kwargs):
        self.context = kwargs.pop('context', None)
        super().__init__(*args, **kwargs)


class AlreadySigned(Exception):
    def __init__(self, *args, **kwargs):
        self.context = kwargs.pop('context', None)
        super().__init__(*args, **kwargs)


class NotYetFinalized(Exception):
    def __init__(self, *args, **kwargs):
        self.context = kwargs.pop('context', None)
        super().__init__(*args, **kwargs)


class InternalError(Exception):
    def __init__(self, *args, **kwargs):
        self.context = kwargs.pop('context', None)
        super().__init__(*args, **kwargs)


class AlreadyVerified(Exception):
    def __init__(self, *args, **kwargs):
        self.context = kwargs.pop('context', None)
        super().__init__(*args, **kwargs)


class InvalidKey(Exception):
    def __init__(self, *args, **kwargs):
        self.context = kwargs.pop('context', None)
        super().__init__(*args, **kwargs)


class InvalidToken(Exception):
    def __init__(self, *args, **kwargs):
        self.context = kwargs.pop('context', None)
        super().__init__(*args, **kwargs)


class CryptographyTimeoutError(TimeoutError):
    def __init__(self, operation_type, elapsed_time, *args, **kwargs):
        self.operation_type = operation_type
        self.elapsed_time = elapsed_time
        self.context = kwargs.pop('context', None)
        message = f"Operation '{operation_type}' timed out after {elapsed_time:.2f} seconds"
        super().__init__(message, *args, **kwargs)


class ConfigurationError(Exception):
    def __init__(self, *args, **kwargs):
        self.context = kwargs.pop('context', None)
        super().__init__(*args, **kwargs)