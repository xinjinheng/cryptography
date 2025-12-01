# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

import sys
import time
import warnings
from typing import Callable, Optional, TypeVar

from cryptography.exceptions import CryptographyTimeoutError
from cryptography.config import get_default_timeout

T = TypeVar('T')


if sys.version_info >= (3, 9):
    import threading
else:
    # For Python 3.8 and below, we'll use a simpler approach without timeout
    threading = None


def timeout(operation_type: str, timeout_seconds: Optional[float] = None) -> Callable[[Callable[..., T]], Callable[..., T]]:
    """Decorator to add timeout control to a function.

    Args:
        operation_type: A string describing the operation type (e.g., "RSA key generation").
        timeout_seconds: The timeout in seconds. If None, use the global default timeout.

    Returns:
        A decorator function.
    """
    def decorator(func: Callable[..., T]) -> Callable[..., T]:
        def wrapper(*args, **kwargs) -> T:
            if timeout_seconds is None:
                timeout_val = get_default_timeout()
            else:
                timeout_val = timeout_seconds

            if timeout_val <= 0:
                # No timeout, just call the function
                return func(*args, **kwargs)

            if sys.version_info >= (3, 9):
                # Use threading with timeout for Python 3.9+
                result = []
                exception = []

                def target():
                    try:
                        result.append(func(*args, **kwargs))
                    except Exception as e:
                        exception.append(e)

                thread = threading.Thread(target=target)
                thread.start()
                thread.join(timeout_val)

                if thread.is_alive():
                    # Thread is still running, timeout occurred
                    elapsed = timeout_val
                    raise CryptographyTimeoutError(
                        operation_type=operation_type,
                        elapsed_time=elapsed,
                        context={"args": args, "kwargs": kwargs}
                    )

                if exception:
                    # Re-raise the exception from the thread
                    raise exception[0]

                # Return the result
                return result[0]
            else:
                # For Python 3.8 and below, just call the function without timeout
                warnings.warn(
                    f"Timeout is not supported in Python {sys.version_info.major}.{sys.version_info.minor}. Ignoring timeout setting.",
                    UserWarning,
                )
                return func(*args, **kwargs)

        return wrapper
    return decorator


def get_operation_context(operation_type: str, **kwargs) -> dict:
    """Create a context dictionary for an operation with relevant metadata.

    Args:
        operation_type: A string describing the operation type.
        **kwargs: Additional metadata to include in the context.

    Returns:
        A dictionary containing the operation context.
    """
    context = {
        "operation_type": operation_type,
        "timestamp": time.time(),
    }
    context.update(kwargs)
    return context