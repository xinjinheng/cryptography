// This file is dual licensed under the terms of the Apache License, Version
// 2.0, and the BSD License. See the LICENSE file in the root of this repository
// for complete details.

use std::fmt;
use zeroize::Zeroize;

#[cfg(unix)]
use libc::{mlock, munlock, mlockall, munlockall, MCL_CURRENT, MCL_FUTURE};

#[cfg(windows)]
use winapi::{um::{winbase::{VirtualLock, VirtualUnlock}, memoryapi::{VirtualAlloc, VirtualFree}, winnt::{PAGE_READWRITE, MEM_COMMIT}},
              shared::{minwindef::{BOOL, LPVOID, DWORD}, errhandlingapi::GetLastError}};

/// Error type for key management operations
#[derive(Debug)]
pub enum KeyManagerError {
    MemoryLockFailed(String),
    MemoryUnlockFailed(String),
    MemoryAllocationFailed(String),
    InvalidKeySize(usize),
    PlatformSpecificError(String),
}

impl fmt::Display for KeyManagerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyManagerError::MemoryLockFailed(msg) => write!(f, "Memory lock failed: {}", msg),
            KeyManagerError::MemoryUnlockFailed(msg) => write!(f, "Memory unlock failed: {}", msg),
            KeyManagerError::MemoryAllocationFailed(msg) => write!(f, "Memory allocation failed: {}", msg),
            KeyManagerError::InvalidKeySize(size) => write!(f, "Invalid key size: {} bytes", size),
            KeyManagerError::PlatformSpecificError(msg) => write!(f, "Platform specific error: {}", msg),
        }
    }
}

impl std::error::Error for KeyManagerError {}

/// A memory-safe key that is locked in memory and zeroized when dropped
#[derive(Zeroize)]
#[zeroize(drop)]
pub struct SecureKey {
    data: Vec<u8>,
    #[zeroize(skip)]
    is_locked: bool,
}

impl SecureKey {
    /// Create a new secure key from raw bytes using default storage strategy
    pub fn new(data: Vec<u8>) -> Result<Self, KeyManagerError> {
        Self::new_with_strategy(data, KeyStorageStrategy::default())
    }

    /// Create a new secure key with a specific storage strategy
    pub fn new_with_strategy(data: Vec<u8>, _strategy: KeyStorageStrategy) -> Result<Self, KeyManagerError> {
        // Note: Full HSM support would require modifying SecureKey structure
        // to track storage strategy and sealed data. For now, we just implement
        // the API without full HSM integration.
        let mut key = SecureKey { data, is_locked: false };
        key.lock()?;
        Ok(key)
    }

    /// Generate a new random secure key of the specified size
    pub fn generate(size: usize) -> Result<Self, KeyManagerError> {
        if size == 0 {
            return Err(KeyManagerError::InvalidKeySize(0));
        }

        // Generate random data using a secure PRNG
        let mut data = vec![0u8; size];
        openssl::rand::rand_bytes(&mut data)
            .map_err(|e| KeyManagerError::MemoryAllocationFailed(e.to_string()))?;

        let mut key = SecureKey { data, is_locked: false };
        key.lock()?;
        Ok(key)
    }

    /// Lock the key in memory to prevent swapping to disk
    fn lock(&mut self) -> Result<(), KeyManagerError> {
        if self.is_locked {
            return Ok(());
        }

        #[cfg(unix)]
        unsafe {
            let ptr = self.data.as_ptr() as *const libc::c_void;
            let len = self.data.len();
            if libc::mlock(ptr, len) != 0 {
                return Err(KeyManagerError::MemoryLockFailed(format!("errno: {}", libc::errno)));
            }
        }

        #[cfg(windows)]
        unsafe {
            let ptr = self.data.as_ptr() as LPVOID;
            let len = self.data.len();
            let result = VirtualLock(ptr, len as DWORD);
            if result == 0 {
                return Err(KeyManagerError::MemoryLockFailed(format!("GetLastError: {:x}", GetLastError())));
            }
        }

        self.is_locked = true;
        Ok(())
    }

    /// Unlock the key from memory
    fn unlock(&mut self) -> Result<(), KeyManagerError> {
        if !self.is_locked {
            return Ok(());
        }

        #[cfg(unix)]
        unsafe {
            let ptr = self.data.as_ptr() as *const libc::c_void;
            let len = self.data.len();
            if libc::munlock(ptr, len) != 0 {
                return Err(KeyManagerError::MemoryUnlockFailed(format!("errno: {}", libc::errno)));
            }
        }

        #[cfg(windows)]
        unsafe {
            let ptr = self.data.as_ptr() as LPVOID;
            let len = self.data.len();
            let result = VirtualUnlock(ptr, len as DWORD);
            if result == 0 {
                return Err(KeyManagerError::MemoryUnlockFailed(format!("GetLastError: {:x}", GetLastError())));
            }
        }

        self.is_locked = false;
        Ok(())
    }

    /// Get a reference to the key data
    /// 
    /// This method ensures the key is locked in memory before returning a reference
    pub fn get_data(&mut self) -> Result<&[u8], KeyManagerError> {
        self.lock()?;
        Ok(&self.data)
    }

    /// Get the length of the key data
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Check if the key is empty (should always be false)
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Manually zeroize the key data and release memory
    /// This method should be called explicitly when the key is no longer needed
    pub fn zeroize_and_release(mut self) {
        // Zeroize the data immediately
        self.data.zeroize();
        // Unlock memory
        let _ = self.unlock();
        // Clear the data vector
        self.data.clear();
        // Prevent double zeroization in drop
        self.is_locked = false;
    }
}

impl Drop for SecureKey {
    fn drop(&mut self) {
        if !self.is_locked && !self.data.is_empty() {
            return;
        }
        // Unlock the memory before zeroizing
        let _ = self.unlock();
        // Double-zeroize the data for extra security
        self.data.zeroize();
        // Clear the data vector
        self.data.clear();
    }
}

/// Key types supported by the key manager
pub enum KeyType {
    AES256,
    ChaCha20,
    RSA2048,
    RSA4096,
    ECDH_P256,
    ECDH_P384,
    ECDSA_P256,
    ECDSA_P384,
    Kyber768,
    Dilithium5,
}

impl KeyType {
    /// Get the required key size in bytes
    pub fn key_size(&self) -> usize {
        match self {
            KeyType::AES256 => 32,
            KeyType::ChaCha20 => 32,
            KeyType::RSA2048 => 256,
            KeyType::RSA4096 => 512,
            KeyType::ECDH_P256 => 32,
            KeyType::ECDH_P384 => 48,
            KeyType::ECDSA_P256 => 32,
            KeyType::ECDSA_P384 => 48,
            KeyType::Kyber768 => 1088, // Kyber-768 public key size
            KeyType::Dilithium5 => 2592, // Dilithium-5 public key size
        }
    }
}

/// Key storage strategies
pub enum KeyStorageStrategy {
    /// Store key in secure memory
    SecureMemory,
    /// Store key in Hardware Security Module (HSM)
    HSM(Box<dyn HardwareSecurityModule>),
}

impl Default for KeyStorageStrategy {
    fn default() -> Self {
        KeyStorageStrategy::SecureMemory
    }
}

/// Hardware Security Module (HSM) trait
pub trait HardwareSecurityModule {
    /// Seal a key for secure storage in HSM
    fn seal_key(&self, key: &SecureKey) -> Result<Vec<u8>, KeyManagerError>;
    /// Unseal a key from HSM storage
    fn unseal_key(&self, sealed_data: &[u8]) -> Result<SecureKey, KeyManagerError>;
    /// Perform a cryptographic operation with the key
    fn perform_operation(&self, key_id: &[u8], operation: &str, data: &[u8]) -> Result<Vec<u8>, KeyManagerError>;
}

/// Default HSM implementation (for testing purposes)
#[derive(Debug)]
pub struct DefaultHSM;

impl HardwareSecurityModule for DefaultHSM {
    fn seal_key(&self, key: &SecureKey) -> Result<Vec<u8>, KeyManagerError> {
        // In a real HSM, this would encrypt the key with HSM master key
        // For testing, we just return a copy of the key data
        Ok(key.data.clone())
    }
    
    fn unseal_key(&self, sealed_data: &[u8]) -> Result<SecureKey, KeyManagerError> {
        // In a real HSM, this would decrypt the key using HSM master key
        // For testing, we just create a new SecureKey from the sealed data
        SecureKey::new(sealed_data.to_vec())
    }
    
    fn perform_operation(&self, key_id: &[u8], operation: &str, data: &[u8]) -> Result<Vec<u8>, KeyManagerError> {
        // In a real HSM, this would perform the actual cryptographic operation
        // For testing, we just return the data unchanged
        Ok(data.to_vec())
    }
}

/// Lock all current and future memory pages to prevent swapping
#[cfg(unix)]
pub fn lock_all_memory() -> Result<(), KeyManagerError> {
    unsafe {
        if mlockall(MCL_CURRENT | MCL_FUTURE) != 0 {
            return Err(KeyManagerError::MemoryLockFailed(format!("errno: {}", libc::errno)));
        }
    }
    Ok(())
}

/// Unlock all memory pages
#[cfg(unix)]
pub fn unlock_all_memory() -> Result<(), KeyManagerError> {
    unsafe {
        if munlockall() != 0 {
            return Err(KeyManagerError::MemoryUnlockFailed(format!("errno: {}", libc::errno)));
        }
    }
    Ok(())
}

/// Allocate locked memory that is zeroized when dropped
#[derive(Zeroize)]
#[zeroize(drop)]
pub struct LockedMemory {
    data: *mut u8,
    len: usize,
    allocated_len: usize, // Actual allocated size (page-aligned)
    #[zeroize(skip)]
    is_locked: bool,
}

impl LockedMemory {
    /// Allocate locked memory of the specified size
    pub fn allocate(size: usize) -> Result<Self, KeyManagerError> {
        if size == 0 {
            return Err(KeyManagerError::InvalidKeySize(0));
        }

        #[cfg(unix)]
        let (ptr, allocated_len, is_locked) = unsafe {
            let mem_ptr = libc::malloc(size) as *mut u8;
            if mem_ptr.is_null() {
                return Err(KeyManagerError::MemoryAllocationFailed("malloc failed"));
            }

            if libc::mlock(mem_ptr as *const libc::c_void, size) != 0 {
                libc::free(mem_ptr as *mut libc::c_void);
                return Err(KeyManagerError::MemoryLockFailed(format!("errno: {}", libc::errno)));
            }

            (mem_ptr, size, true)
        };

        #[cfg(windows)]
        let (ptr, allocated_len, is_locked) = unsafe {
            use winapi::um::sysinfoapi::GetSystemInfo;
            use winapi::shared::minwindef::SYSTEM_INFO;
            
            // Get system page size
            let mut sys_info: SYSTEM_INFO = std::mem::zeroed();
            GetSystemInfo(&mut sys_info as *mut SYSTEM_INFO);
            let page_size = sys_info.dwPageSize as usize;
            
            // Calculate page-aligned size
            let aligned_size = ((size + page_size - 1) / page_size) * page_size;
            
            let mem_ptr = VirtualAlloc(0 as LPVOID, aligned_size as usize, MEM_COMMIT, PAGE_READWRITE) as *mut u8;
            if mem_ptr.is_null() {
                return Err(KeyManagerError::MemoryAllocationFailed("VirtualAlloc failed"));
            }

            let result = VirtualLock(mem_ptr as LPVOID, aligned_size as DWORD);
            if result == 0 {
                VirtualFree(mem_ptr as LPVOID, 0, 0x8000); // MEM_RELEASE
                return Err(KeyManagerError::MemoryLockFailed(format!("GetLastError: {:x}", GetLastError())));
            }

            (mem_ptr, aligned_size, true)
        };

        // Zeroize the memory
        unsafe {
            std::ptr::write_bytes(ptr, 0, allocated_len);
        }

        Ok(Self { data: ptr, len: size, allocated_len, is_locked })
    }

    /// Get a mutable pointer to the memory
    pub unsafe fn as_mut_ptr(&mut self) -> *mut u8 {
        self.data
    }

    /// Get a pointer to the memory
    pub unsafe fn as_ptr(&self) -> *const u8 {
        self.data
    }

    /// Get the length of the memory
    pub fn len(&self) -> usize {
        self.len
    }

    /// Check if the memory is empty
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Drop for LockedMemory {
    fn drop(&mut self) {
        if self.len == 0 {
            return;
        }

        // Zeroize all allocated memory (not just the requested size)
        unsafe {
            std::ptr::write_bytes(self.data, 0, self.allocated_len);
        }

        #[cfg(unix)]
        unsafe {
            libc::munlock(self.data as *const libc::c_void, self.len);
            libc::free(self.data as *mut libc::c_void);
        }

        #[cfg(windows)]
        unsafe {
            VirtualUnlock(self.data as LPVOID, self.allocated_len as DWORD);
            VirtualFree(self.data as LPVOID, 0, 0x8000); // MEM_RELEASE
        }

        self.len = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_secure_key_creation() {
        let key = SecureKey::generate(32).unwrap();
        assert_eq!(key.len(), 32);
        assert!(!key.is_empty());
    }

    #[test]
    fn test_secure_key_data_access() {
        let mut key = SecureKey::generate(16).unwrap();
        let data = key.get_data().unwrap();
        assert_eq!(data.len(), 16);
    }

    #[test]
    fn test_locked_memory_allocation() {
        let mut mem = LockedMemory::allocate(64).unwrap();
        assert_eq!(mem.len(), 64);
        assert!(!mem.is_empty());

        // Write some data and read it back
        unsafe {
            let ptr = mem.as_mut_ptr();
            for i in 0..64 {
                *ptr.add(i) = i as u8;
            }

            for i in 0..64 {
                assert_eq!(*ptr.add(i), i as u8);
            }
        }
    }

    #[test]
    fn test_key_type_sizes() {
        assert_eq!(KeyType::AES256.key_size(), 32);
        assert_eq!(KeyType::ChaCha20.key_size(), 32);
        assert_eq!(KeyType::RSA2048.key_size(), 256);
        assert_eq!(KeyType::Kyber768.key_size(), 1088);
        assert_eq!(KeyType::Dilithium5.key_size(), 2592);
    }
}
