// This file is dual licensed under the terms of the Apache License, Version
// 2.0, and the BSD License. See the LICENSE file in the root of this repository
// for complete details.

use pq_crystals_dilithium::{dilithium5, DilithiumError};
use pq_crystals_kyber::{kyber1024, KyberError};
use std::vec::Vec;

// Kyber key encapsulation mechanism
pub fn kyber_keypair() -> (Vec<u8>, Vec<u8>) {
    let (pk, sk) = kyber1024::keypair();
    (pk.to_vec(), sk.to_vec())
}

pub fn kyber_encap(pk: &[u8]) -> Result<(Vec<u8>, Vec<u8>), KyberError> {
    let (ct, ss) = kyber1024::encap(pk)?;
    Ok((ct.to_vec(), ss.to_vec()))
}

pub fn kyber_decap(ct: &[u8], sk: &[u8]) -> Result<Vec<u8>, KyberError> {
    let ss = kyber1024::decap(ct, sk)?;
    Ok(ss.to_vec())
}

// Dilithium digital signature
pub fn dilithium_keypair() -> (Vec<u8>, Vec<u8>) {
    let (pk, sk) = dilithium5::keypair();
    (pk.to_vec(), sk.to_vec())
}

pub fn dilithium_sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, DilithiumError> {
    let sig = dilithium5::sign(sk, msg)?;
    Ok(sig.to_vec())
}

pub fn dilithium_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), DilithiumError> {
    dilithium5::verify(pk, msg, sig)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_kyber() {
        let (pk, sk) = kyber_keypair();
        let (ct, ss) = kyber_encap(&pk).unwrap();
        let ss_dec = kyber_decap(&ct, &sk).unwrap();
        assert_eq!(ss, ss_dec);
    }

    #[test]
    fn test_dilithium() {
        let (pk, sk) = dilithium_keypair();
        let msg = b"test message";
        let sig = dilithium_sign(&sk, msg).unwrap();
        assert!(dilithium_verify(&pk, msg, &sig).is_ok());
    }
}