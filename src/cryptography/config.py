# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

from __future__ import annotations

import os
import typing
from typing import Optional

DEFAULT_TIMEOUT = 30.0


class CryptographyConfig:
    _instance: Optional["CryptographyConfig"] = None
    _default_timeout: float
    
    def __new__(cls) -> "CryptographyConfig":
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            # Load default timeout from environment variable
            cls._instance._default_timeout = float(
                os.environ.get("CRYPTOGRAPHY_DEFAULT_TIMEOUT", DEFAULT_TIMEOUT)
            )
        return cls._instance
    
    @property
    def default_timeout(self) -> float:
        return self._default_timeout
    
    @default_timeout.setter
    def default_timeout(self, value: float) -> None:
        if value <= 0:
            raise ValueError("Timeout must be a positive number")
        self._default_timeout = value


config = CryptographyConfig()
