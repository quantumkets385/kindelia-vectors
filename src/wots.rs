use crate::sha3::{sha3_256, Hash};

pub const SIGN_SUM: u32 = 4080;

pub fn digest_sum(dig: &Hash) -> u32 {
    dig.iter().map(|&b| b as u32).sum()
}

pub fn hash_chain(mut x: Hash, steps: u32) -> Hash {
    for _ in 0..steps {
        x = sha3_256(&x);
    }
    x
}

// wallet secret_n = sha3_256(seed | start | level | n), 56 bytes le
pub fn wallet_secret(seed: &Hash, start: u64, level: u64, idx: u64) -> Hash {
    let mut buf = [0u8; 56];
    buf[0..32].copy_from_slice(seed);
    buf[32..40].copy_from_slice(&start.to_le_bytes());
    buf[40..48].copy_from_slice(&level.to_le_bytes());
    buf[48..56].copy_from_slice(&idx.to_le_bytes());
    sha3_256(&buf)
}

pub fn sign_part(sk: &Hash, chain: u8) -> Hash {
    let mut buf = [0u8; 33];
    buf[0..32].copy_from_slice(sk);
    buf[32] = chain;
    sha3_256(&buf)
}

pub fn sign_key(sk: &Hash) -> Hash {
    let mut tops = [0u8; 1024];
    for i in 0..32 {
        let top = hash_chain(sign_part(sk, i as u8), 255);
        tops[32 * i..32 * (i + 1)].copy_from_slice(&top);
    }
    sha3_256(&tops)
}

pub fn sign_make(sk: &Hash, dig: &Hash) -> [u8; 1024] {
    let mut sig = [0u8; 1024];
    for i in 0..32 {
        let link = hash_chain(sign_part(sk, i as u8), dig[i] as u32);
        sig[32 * i..32 * (i + 1)].copy_from_slice(&link);
    }
    sig
}

// raw wots open (clang/sign.c sign_open, bend/sign.bend Sign.open)
pub fn sign_open(sig: &[u8; 1024], dig: &Hash) -> Hash {
    let mut tops = [0u8; 1024];
    for i in 0..32 {
        let mut link = [0u8; 32];
        link.copy_from_slice(&sig[32 * i..32 * (i + 1)]);
        let top = hash_chain(link, (255 - dig[i]) as u32);
        tops[32 * i..32 * (i + 1)].copy_from_slice(&top);
    }
    sha3_256(&tops)
}

// guarded tx open: rejects digests whose byte sum != 4080 (clang/tx.c tx_open, bend/tx.bend Tx.open)
pub fn tx_open(sig: &[u8; 1024], dig: &Hash) -> Option<Hash> {
    if digest_sum(dig) != SIGN_SUM {
        return None;
    }
    Some(sign_open(sig, dig))
}
