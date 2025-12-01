# This file is dual licensed under the terms of the Apache License, Version
# 2.0, and the BSD License. See the LICENSE file in the root of this repository
# for complete details.

from __future__ import annotations

import os
import sys
import warnings
from typing import Optional

# Default timeout in seconds
DEFAULT_TIMEOUT = 30

# Global timeout configuration
_global_timeout: Optional[float] = None


# Check if Python version supports timeout (3.8+ for threading.Timer with cancel)
def _supports_timeout() -> bool:
    return sys.version_info >= (3, 8)


# Get default timeout from environment variable or global configuration
def get_default_timeout() -> Optional[float]:
    global _global_timeout
    
    # Check environment variable first
    env_timeout = os.getenv("CRYPTOGRAPHY_DEFAULT_TIMEOUT")
    if env_timeout is not None:
        try:
            return float(env_timeout)
        except ValueError:
            warnings.warn(
                f"Invalid value for CRYPTOGRAPHY_DEFAULT_TIMEOUT: {env_timeout}",
                RuntimeWarning
            )
    
    # Check global configuration
    if _global_timeout is not None:
        return _global_timeout
    
    # Return default timeout
    return DEFAULT_TIMEOUT


# Set global timeout configuration
def set_global_timeout(timeout: Optional[float]) -> None:
    global _global_timeout
    
    if timeout is not None and timeout <= 0:
        raise ValueError("Timeout must be a positive number or None")
    
    _global_timeout = timeout


# Reset global timeout configuration to default
def reset_global_timeout() -> None:
    global _global_timeout
    _global_timeout = None


# Timeout decorator for functions
def timeout(timeout_seconds: Optional[float] = None) -> callable:
    def decorator(func: callable) -> callable:
        def wrapper(*args, **kwargs) -> any:
            # Get timeout value
            timeout_val = timeout_seconds
            if timeout_val is None:
                timeout_val = get_default_timeout()
            
            # If timeout is None or not supported, call function directly
            if timeout_val is None or not _supports_timeout():
                if timeout_val is not None and not _supports_timeout():
                    warnings.warn(
                        "Timeout is not supported in this Python version",
                        RuntimeWarning
                    )
                return func(*args, **kwargs)
            
            # Import threading here to avoid circular imports
            import threading
            
            # Create a thread to run the function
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
            
            # If thread is still alive, raise timeout error
            if thread.is_alive():
                # Try to cancel the thread (only supported in Python 3.8+)
                thread.cancel()
                thread.join()
                
                # Raise timeout error
                operation_type = func.__name__
                raise CryptographyTimeoutError(
                    f"Operation {operation_type} timed out after {timeout_val} seconds",
                    operation_type,
                    timeout_val
                )
            
            # If exception occurred in thread, re-raise it
            if exception:
                raise exception[0]
            
            # Return result
            return result[0]
        
        return wrapper
    
    return decorator


# Import CryptographyTimeoutError here to avoid circular imports
from cryptography.exceptions import CryptographyTimeoutError