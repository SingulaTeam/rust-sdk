//! EIP-712 under the protocol's domain, as the contracts hash it.

use std::sync::LazyLock;

use sha3::{Digest as _, Keccak256};

use super::JournalParams;

/// The EIP-712 digest of a struct hash under the protocol's domain:
/// `keccak256(0x1901 ‖ domain ‖ structHash)`, the domain being
/// `{name "Singula", version "1", chainId, verifyingContract = SingulaProtocol}`.
pub(super) fn eip712_digest(params: JournalParams, struct_hash: &[u8; 32]) -> [u8; 32] {
    static DOMAIN_TYPE: LazyLock<[u8; 32]> = LazyLock::new(|| {
        keccak(&[
            b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
        ])
    });
    let mut verifying = [0u8; 32];
    verifying[12..].copy_from_slice(&params.protocol.0);
    let domain = keccak(&[
        DOMAIN_TYPE.as_slice(),
        &keccak(&[b"Singula"]),
        &keccak(&[b"1"]),
        &word(params.chain_id),
        &verifying,
    ]);
    keccak(&[b"\x19\x01", &domain, struct_hash])
}

/// `v` as an ABI word.
pub(super) fn word(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

/// Keccak-256 of the parts, back to back.
pub(super) fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    parts
        .iter()
        .fold(Keccak256::new(), sha3::Digest::chain_update)
        .finalize()
        .into()
}
