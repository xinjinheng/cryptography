# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

from __future__ import annotations

import asyncio
import functools
import os
import sys
import threading
import time
import typing
from typing import Any, Callable, TypeVar, cast

from cryptography.config import config as global_config
from cryptography.exceptions import CryptographyTimeoutError


if sys.version_info >= (3, 9):
    from functools import wraps
else:
    from functools import wraps

T = TypeVar("T")


def get_default_timeout() -> float:
    return global_config.default_timeout


def timeout(
    timeout: float | None = None,
    operation_type: str = "unknown",
) -> Callable[[Callable[..., T]], Callable[..., T]]:
    """
    A decorator that adds timeout control to a function.
    
    Args:
        timeout: Timeout in seconds. If None, uses the global default timeout.
        operation_type: Type of operation being performed for error reporting.
    """
    def decorator(func: Callable[..., T]) -> Callable[..., T]:
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> T:
            actual_timeout = timeout if timeout is not None else get_default_timeout()
            
            # Handle Python 3.8 and below by ignoring timeout
            if sys.version_info < (3, 9):
                import warnings
                warnings.warn(
                    "Timeout is not supported on Python 3.8 and below. "
                    "Operation will proceed without timeout control.",
                    UserWarning,
                    stacklevel=2
                )
                return func(*args, **kwargs)
            
            # For async functions
            if asyncio.iscoroutinefunction(func):
                @wraps(func)
                async def async_wrapper(*args: Any, **kwargs: Any) -> T:
                    start_time = time.perf_counter()
                    try:
                        return await asyncio.wait_for(
                            func(*args, **kwargs), timeout=actual_timeout
                        )
                    except asyncio.TimeoutError:
                        elapsed = time.perf_counter() - start_time
                        raise CryptographyTimeoutError(
                            f"Operation {operation_type} timed out after {elapsed:.2f} seconds",
                            operation_type=operation_type,
                            elapsed=elapsed
                        ) from None
                return cast(Callable[..., T], async_wrapper)
            # For sync functions
            else:
                def sync_wrapper(*args: Any, **kwargs: Any) -> T:
                    result: list[Any] = []
                    exception: list[Exception] = []
                    
                    def target() -> None:
                        try:
                            result.append(func(*args, **kwargs))
                        except Exception as e:
                            exception.append(e)
                    
                    thread = threading.Thread(target=target, daemon=True)
                    start_time = time.perf_counter()
                    thread.start()
                    thread.join(timeout=actual_timeout)
                    
                    if thread.is_alive():
                        elapsed = time.perf_counter() - start_time
                        raise CryptographyTimeoutError(
                            f"Operation {operation_type} timed out after {elapsed:.2f} seconds",
                            operation_type=operation_type,
                            elapsed=elapsed
                        )
                    
                    if exception:
                        raise exception[0]
                    
                    return result[0]
                
                return cast(Callable[..., T], sync_wrapper)
        return wrapper
    return decorator


def add_exception_context(
    exc: Exception,
    context: dict[str, Any]
) -> Exception:
    """
    Adds context information to an exception if it supports the context attribute.
    """
    if hasattr(exc, "context"):
        exc.context.update(context)
    return exc
