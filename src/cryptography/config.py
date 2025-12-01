# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

import os
import warnings
from typing import Optional

DEFAULT_TIMEOUT = 30.0  # seconds


class CryptographyConfig:
    def __init__(self):
        self._default_timeout = DEFAULT_TIMEOUT
        self._load_from_env()

    def _load_from_env(self):
        env_timeout = os.getenv("CRYPTOGRAPHY_DEFAULT_TIMEOUT")
        if env_timeout is not None:
            try:
                self._default_timeout = float(env_timeout)
            except ValueError:
                warnings.warn(
                    f"Invalid value for CRYPTOGRAPHY_DEFAULT_TIMEOUT: {env_timeout}. Using default {DEFAULT_TIMEOUT} seconds.",
                    UserWarning,
                )

    @property
    def default_timeout(self) -> float:
        return self._default_timeout

    @default_timeout.setter
    def default_timeout(self, value: float) -> None:
        if value <= 0:
            raise ValueError("Timeout must be a positive float")
        self._default_timeout = value


# Global configuration instance
config = CryptographyConfig()


def get_default_timeout() -> float:
    """Return the current default timeout value in seconds."""
    return config.default_timeout


def set_default_timeout(timeout: float) -> None:
    """Set the global default timeout value in seconds."""
    config.default_timeout = timeout