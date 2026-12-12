use crate::sha3::{sha3_256, Hash};
use crate::wots::{digest_sum, sign_make, SIGN_SUM};

pub const BLOCK_TIME: i64 = 4;
pub const BLOCK_WORK: u64 = 1 << 24;
pub const KI: u64 = 1_000_000;
pub const BASE_REWARD: u64 = 10 * KI;
pub const HALVE_SHIFT: u32 = 26;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Diff {
    pub mant: u64,
    pub expo: i64,
}

pub struct TxFields<'a> {
    pub from: Hash,
    pub next: Hash,
    pub fees: u64,
    pub work: u64,
    pub size: u64,
    pub salt: u64,
    pub body: &'a [u8],
}

pub fn tx_head(tx: &TxFields<'_>) -> Vec<u8> {
    let mut wire = Vec::with_capacity(104 + tx.body.len());
    wire.extend_from_slice(&tx.from);
    wire.extend_from_slice(&tx.next);
    wire.extend_from_slice(&tx.fees.to_le_bytes());
    wire.extend_from_slice(&tx.work.to_le_bytes());
    wire.extend_from_slice(&tx.size.to_le_bytes());
    wire.extend_from_slice(&tx.salt.to_le_bytes());
    wire.extend_from_slice(&(tx.body.len() as u64).to_le_bytes());
    wire.extend_from_slice(tx.body);
    wire
}

// network-bound digest covers (start, level) before unsigned tx bytes
pub fn tx_digest(start: u64, level: u64, head: &[u8]) -> Hash {
    let mut buf = Vec::with_capacity(16 + head.len());
    buf.extend_from_slice(&start.to_le_bytes());
    buf.extend_from_slice(&level.to_le_bytes());
    buf.extend_from_slice(head);
    sha3_256(&buf)
}

pub fn tx_sign(
    start: u64,
    level: u64,
    sk: &Hash,
    base: &TxFields<'_>,
) -> (u64, Hash, [u8; 1024], Vec<u8>) {
    let mut salt = base.salt;
    loop {
        let cur = TxFields {
            from: base.from,
            next: base.next,
            fees: base.fees,
            work: base.work,
            size: base.size,
            salt,
            body: base.body,
        };
        let head = tx_head(&cur);
        let dig = tx_digest(start, level, &head);
        if digest_sum(&dig) == SIGN_SUM {
            let sig = sign_make(sk, &dig);
            let mut wire = Vec::with_capacity(head.len() + sig.len());
            wire.extend_from_slice(&head);
            wire.extend_from_slice(&sig);
            return (salt, dig, sig, wire);
        }
        salt = salt.wrapping_add(1);
    }
}

pub fn block_bytes(prev: &Hash, time: u64, nonc: u64, mine: &Hash, txns: &[Vec<u8>]) -> Vec<u8> {
    let tx_len: usize = txns.iter().map(Vec::len).sum();
    let mut wire = Vec::with_capacity(88 + tx_len);
    wire.extend_from_slice(prev);
    wire.extend_from_slice(&time.to_le_bytes());
    wire.extend_from_slice(&nonc.to_le_bytes());
    wire.extend_from_slice(mine);
    wire.extend_from_slice(&(txns.len() as u64).to_le_bytes());
    for t in txns {
        wire.extend_from_slice(t);
    }
    wire
}

pub fn block_head(wire: &[u8]) -> (Hash, [u8; 112], Hash, Hash) {
    let pack = sha3_256(&wire[80..]);
    let mut hdr = [0u8; 112];
    hdr[0..80].copy_from_slice(&wire[0..80]);
    hdr[80..112].copy_from_slice(&pack);

    let mut core_in = [0u8; 104];
    core_in[0..40].copy_from_slice(&hdr[0..40]);
    core_in[40..104].copy_from_slice(&hdr[48..112]);
    let core = sha3_256(&core_in);

    let mut hash_in = [0u8; 40];
    hash_in[0..32].copy_from_slice(&core);
    hash_in[32..40].copy_from_slice(&hdr[40..48]);
    let bh = sha3_256(&hash_in);
    (pack, hdr, core, bh)
}

pub fn diff_at(start: u64, level: u64, height: u64, prev_time: u64) -> Diff {
    // signed division truncates toward zero, matching clang/block.c and bend/block.bend
    let x = (height as i64) - ((prev_time as i64) - (start as i64)) / BLOCK_TIME;
    let q = x.div_euclid(1024);
    let r = x.rem_euclid(1024);
    Diff {
        mant: (1024 + r) as u64,
        expo: (level as i64) + q - 10,
    }
}

pub fn diff_work(d: Diff) -> u128 {
    if d.expo >= 0 {
        if d.expo > 116 {
            1u128 << 127
        } else {
            (d.mant as u128) << (d.expo as u32)
        }
    } else if d.expo > -64 {
        let v = d.mant >> ((-d.expo) as u32);
        if v == 0 {
            1
        } else {
            v as u128
        }
    } else {
        1
    }
}

// exact 256-bit le integer check for hash * difficulty < 2^256
pub fn diff_meets(d: Diff, h: &Hash) -> bool {
    let mult = if d.expo >= 0 {
        d.mant
    } else {
        diff_work(d) as u64
    };
    let bits: i64 = if d.expo >= 0 { 256 - d.expo } else { 256 };

    let mut limb = [0u64; 5];
    let mut carry: u128 = 0;
    for i in 0..4 {
        let mut w = [0u8; 8];
        w.copy_from_slice(&h[8 * i..8 * (i + 1)]);
        carry += (u64::from_le_bytes(w) as u128) * (mult as u128);
        limb[i] = carry as u64;
        carry >>= 64;
    }
    limb[4] = carry as u64;

    for (i, &val) in limb.iter().enumerate() {
        let low = (i as i64) * 64;
        let over = if bits <= low {
            val
        } else if bits >= low + 64 {
            0
        } else {
            val >> ((bits - low) as u32)
        };
        if over != 0 {
            return false;
        }
    }
    true
}

pub fn block_reward(height: u64) -> u64 {
    let era = height >> HALVE_SHIFT;
    if era < 64 {
        BASE_REWARD >> era
    } else {
        0
    }
}
