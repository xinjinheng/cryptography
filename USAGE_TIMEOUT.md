# Cryptography Timeout Control Usage Guide

## Overview

This guide demonstrates how to use the new timeout control feature in the cryptography library to prevent hanging on potentially long-running cryptographic operations.

## Features

1. **Global Configuration**: Set default timeout globally via environment variable or config object
2. **Per-Operation Override**: Specify timeout for individual operations
3. **Exception Context**: Rich error information including operation type, elapsed time, and context
4. **Version Compatibility**: Automatically disabled for Python <3.9 with warnings

## Usage Examples

### 1. Global Configuration

#### Environment Variable
```bash
# Set default timeout to 60 seconds
set CRYPTOGRAPHY_DEFAULT_TIMEOUT=60
```

#### Programmatic Configuration
```python
from cryptography.config import config

# Set default timeout to 60 seconds
config.default_timeout = 60.0

# Get current default timeout
print(config.default_timeout)  # Output: 60.0
```

### 2. RSA Key Generation with Timeout

```python
from cryptography.hazmat.primitives.asymmetric import rsa

# Use global default timeout
private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)

# Override with custom timeout
private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,
    timeout=10.0
)
```

### 3. Fernet File Encryption/Decryption with Timeout

```python
from cryptography.fernet import Fernet

# Generate a key
key = Fernet.generate_key()
fernet = Fernet(key)

# Encrypt file with custom timeout
fernet.encrypt_file("plaintext.txt", "encrypted.txt", timeout=30)

# Decrypt file with custom timeout
fernet.decrypt_file("encrypted.txt", "decrypted.txt", timeout=30)
```

### 4. X.509 Certificate Chain Verification with Timeout

```python
from cryptography import x509
from cryptography.x509.verification import PolicyBuilder, Store

# Load certificate and CA bundle
cert = x509.load_pem_x509_certificate(open("cert.pem", "rb").read())
ca_cert = x509.load_pem_x509_certificate(open("ca.pem", "rb").read())
store = Store([ca_cert])

# Build verifier with timeout
verifier = PolicyBuilder().store(store).build_server_verifier("example.com")

# Verify certificate chain with custom timeout
result = verifier.verify(cert, timeout=10.0)
```

### 5. Exception Handling

```python
from cryptography.exceptions import CryptographyTimeoutError
from cryptography.hazmat.primitives.asymmetric import rsa

try:
    # This will fail if key generation takes longer than 1 second
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=4096,
        timeout=1.0
    )
except CryptographyTimeoutError as e:
    print(f"Timeout occurred: {e}")
    print(f"Operation type: {e.operation_type}")
    print(f"Elapsed time: {e.elapsed:.2f} seconds")
    print(f"Context: {e.context}")
```

## Supported Operations

1. **Asymmetric Key Generation**
   - RSA: `rsa.generate_private_key()`
   - DSA: `dsa_generate_parameters()`, `dsa.generate_private_key()`
   - EC: `ec.generate_private_key()`

2. **Fernet Operations**
   - `Fernet.encrypt_file()`
   - `Fernet.decrypt_file()`

3. **X.509 Certificate Verification**
   - `ClientVerifier.verify()`
   - `ServerVerifier.verify()`

## Compatibility

- **Python 3.9+**: Full timeout support with thread-based cancellation
- **Python 3.8 and below**: Timeout is ignored with a warning
