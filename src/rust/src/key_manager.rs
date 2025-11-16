// This file is dual licensed under the terms of the Apache License, Version
// 2.0, and the BSD License. See the LICENSE file in the root of this repository
// for complete details.

use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};
use zeroize::Zeroize;

use cryptography_key_manager::{SecureKey, KeyType, LockedMemory, KeyManagerError};

/// A memory-safe key that is locked in memory and zeroized when dropped
#[pyclass(frozen, module = "cryptography.hazmat.bindings._rust.openssl", name = "SecureKey")]
pub struct PySecureKey {
    inner: SecureKey,
}

#[pymethods]
impl PySecureKey {
    /// Generate a new random secure key
    /// 
    /// Args:
    ///     key_type: The type of key to generate
    /// 
    /// Returns:
    ///     A new secure key instance
    #[staticmethod]
    fn generate(key_type: &str) -> PyResult<Self> {
        let key_type = match key_type {
            "aes-256" => KeyType::AES256,
            "chacha20" => KeyType::ChaCha20,
            "rsa-2048" => KeyType::RSA2048,
            "rsa-4096" => KeyType::RSA4096,
            "ecdh-p256" => KeyType::ECDH_P256,
            "ecdh-p384" => KeyType::ECDH_P384,
            "ecdsa-p256" => KeyType::ECDSA_P256,
            "ecdsa-p384" => KeyType::ECDSA_P384,
            "kyber-768" => KeyType::Kyber768,
            "dilithium-5" => KeyType::Dilithium5,
            _ => return Err(PyErr::new::<pyo3::exceptions::PyValueError, _>(format!("Unsupported key type: {}", key_type))),
        };

        let secure_key = SecureKey::generate(key_type.key_size())
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(e.to_string()))?;

        Ok(Self { inner: secure_key })
    }

    /// Create a secure key from raw bytes
    /// 
    /// Args:
    ///     data: The raw key bytes
    /// 
    /// Returns:
    ///     A new secure key instance
    #[staticmethod]
    fn from_bytes(data: &[u8]) -> PyResult<Self> {
        let secure_key = SecureKey::new(data.to_vec())
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(e.to_string()))?;

        Ok(Self { inner: secure_key })
    }

    /// Get the key data as bytes
    fn public_bytes(&mut self) -> PyResult<PyObject> {
        let data = self.inner.get_data()
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(e.to_string()))?;

        Python::with_gil(|py| Ok(PyBytes::new(py, data).into_py(py)))
    }

    /// Get the length of the key
    fn len(&self) -> usize {
        self.inner.len()
    }

    /// Check if the key is empty
    fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Return a string representation of the secure key
    fn __str__(&self) -> PyResult<String> {
        Ok(format!("<SecureKey len={} locked={:?}>", self.inner.len(), self.inner.is_locked))
    }

    /// Return a representation of the secure key
    fn __repr__(&self) -> PyResult<String> {
        self.__str__()
    }
}

impl Drop for PySecureKey {
    fn drop(&mut self) {
        // The inner SecureKey will be zeroized automatically
    }
}

/// Locked memory that is zeroized when dropped
#[pyclass(frozen, module = "cryptography.hazmat.bindings._rust.openssl", name = "LockedMemory")]
pub struct PyLockedMemory {
    inner: LockedMemory,
}

#[pymethods]
impl PyLockedMemory {
    /// Allocate locked memory of the specified size
    /// 
    /// Args:
    ///     size: The size of memory to allocate in bytes
    /// 
    /// Returns:
    ///     A new locked memory instance
    #[staticmethod]
    fn allocate(size: usize) -> PyResult<Self> {
        let locked_mem = LockedMemory::allocate(size)
            .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(e.to_string()))?;

        Ok(Self { inner: locked_mem })
    }

    /// Get the length of the locked memory
    fn len(&self) -> usize {
        self.inner.len()
    }

    /// Check if the locked memory is empty
    fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Return a string representation of the locked memory
    fn __str__(&self) -> PyResult<String> {
        Ok(format!("<LockedMemory len={}>", self.inner.len()))
    }

    /// Return a representation of the locked memory
    fn __repr__(&self) -> PyResult<String> {
        self.__str__()
    }
}

impl Drop for PyLockedMemory {
    fn drop(&mut self) {
        // The inner LockedMemory will be zeroized automatically
    }
}

/// Lock all current and future memory pages to prevent swapping
#[pyfunction]
pub fn lock_all_memory() -> PyResult<()> {
    #[cfg(unix)]
    cryptography_key_manager::lock_all_memory()
        .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(e.to_string()))?;

    Ok(())
}

/// Unlock all memory pages
#[pyfunction]
pub fn unlock_all_memory() -> PyResult<()> {
    #[cfg(unix)]
    cryptography_key_manager::unlock_all_memory()
        .map_err(|e| PyErr::new::<pyo3::exceptions::PyRuntimeError, _>(e.to_string()))?;

    Ok(())
}

/// Key manager module initialization
#[pymodule(name = "key_manager")]
pub fn py_key_manager(_py: Python<'_>, m: &PyModule) -> PyResult<()> {
    m.add_class::<PySecureKey>()?;
    m.add_class::<PyLockedMemory>()?;
    m.add_function(wrap_pyfunction!(lock_all_memory, m)?)?;
    m.add_function(wrap_pyfunction!(unlock_all_memory, m)?)?;

    Ok(())
}
