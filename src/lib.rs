pub mod json;
pub mod sha3;
pub mod wire;
pub mod wots;

use std::collections::BTreeMap;

use crate::json::Value;
use crate::sha3::{hex_decode, hex_decode_32, hex_encode, sha3_256};
use crate::wire::{
    block_bytes, block_head, block_reward, diff_at, diff_meets, diff_work, tx_digest, tx_head,
    tx_sign, TxFields,
};
use crate::wots::{digest_sum, sign_key, sign_make, sign_open, sign_part, tx_open, wallet_secret};

fn eq<T: PartialEq + std::fmt::Debug>(label: &str, got: T, want: T) -> Result<(), String> {
    if got != want {
        return Err(format!("{}: want {:?}, got {:?}", label, want, got));
    }
    Ok(())
}

pub fn verify_suite(src: &str) -> Result<(String, usize), String> {
    let root = json::parse(src)?;
    let target = root.get("spec_target")?.as_str()?.to_string();
    let mut checks = 0usize;

    checks += verify_sha3(root.get("sha3_256")?)?;
    checks += verify_wallet(root.get("wallet")?)?;
    checks += verify_wots(root.get("wots")?)?;
    let (tx_checks, tx_wires) = verify_txns(root.get("transactions")?)?;
    checks += tx_checks;
    checks += verify_blocks(root.get("blocks")?, &tx_wires)?;
    checks += verify_diff(root.get("difficulty")?)?;
    checks += verify_rewards(root.get("rewards")?)?;

    Ok((target, checks))
}

fn verify_sha3(node: &Value) -> Result<usize, String> {
    let mut buf = [0u8; 1024];
    for (i, b) in buf.iter_mut().enumerate() {
        *b = ((i * 37 + 13) & 0xff) as u8;
    }
    let mut n = 0;
    for c in node.get("cases")?.as_arr()? {
        let len = c.get("length")?.as_u64()? as usize;
        let want = c.get("hash")?.as_str()?;
        let got = hex_encode(&sha3_256(&buf[..len]));
        eq(&format!("sha3[{}]", len), got.as_str(), want)?;
        n += 1;
    }
    Ok(n)
}

fn verify_wallet(node: &Value) -> Result<usize, String> {
    let seed = hex_decode_32(node.get("seed")?.as_str()?)?;
    let start = node.get("start")?.as_u64()?;
    let level = node.get("level")?.as_u64()?;
    let mut n = 0;
    for item in node.get("derived")?.as_arr()? {
        let idx = item.get("index")?.as_u64()?;
        let sk = wallet_secret(&seed, start, level, idx);
        let pk = sign_key(&sk);
        eq(
            &format!("wallet[{}].secret", idx),
            hex_encode(&sk).as_str(),
            item.get("secret")?.as_str()?,
        )?;
        eq(
            &format!("wallet[{}].key", idx),
            hex_encode(&pk).as_str(),
            item.get("key")?.as_str()?,
        )?;
        n += 2;
    }
    Ok(n)
}

fn verify_wots(node: &Value) -> Result<usize, String> {
    let sk = hex_decode_32(node.get("secret")?.as_str()?)?;
    let pk = hex_decode_32(node.get("key")?.as_str()?)?;
    eq("wots.key", sign_key(&sk), pk)?;
    let mut n = 1;

    for p in node.get("parts")?.as_arr()? {
        let chain = p.get("chain")?.as_u64()? as u8;
        let got = hex_encode(&sign_part(&sk, chain));
        eq(
            &format!("wots.part[{}]", chain),
            got.as_str(),
            p.get("part")?.as_str()?,
        )?;
        n += 1;
    }

    let ep = node.get("endpoints")?;
    let dig = hex_decode_32(ep.get("digest")?.as_str()?)?;
    eq(
        "wots.endpoints.sum",
        digest_sum(&dig),
        ep.get("digest_sum")?.as_u64()? as u32,
    )?;
    let sig = sign_make(&sk, &dig);
    eq(
        "wots.endpoints.sign_sha3",
        hex_encode(&sha3_256(&sig)).as_str(),
        ep.get("sign_sha3")?.as_str()?,
    )?;
    eq(
        "wots.endpoints.link_0",
        hex_encode(&sig[0..32]).as_str(),
        ep.get("link_0")?.as_str()?,
    )?;
    eq(
        "wots.endpoints.link_16",
        hex_encode(&sig[16 * 32..17 * 32]).as_str(),
        ep.get("link_16")?.as_str()?,
    )?;
    eq(
        "wots.endpoints.link_31",
        hex_encode(&sig[31 * 32..32 * 32]).as_str(),
        ep.get("link_31")?.as_str()?,
    )?;
    eq(
        "wots.endpoints.open",
        hex_encode(&sign_open(&sig, &dig)).as_str(),
        ep.get("opened_key")?.as_str()?,
    )?;
    n += 6;

    for bad in node.get("invalid_sums")?.as_arr()? {
        let bdig = hex_decode_32(bad.get("digest")?.as_str()?)?;
        let sum = bad.get("digest_sum")?.as_u64()? as u32;
        let want_ok = bad.get("tx_open_valid")?.as_bool()?;
        eq(&format!("wots.bad[{}].sum", sum), digest_sum(&bdig), sum)?;
        eq(
            &format!("wots.bad[{}].tx_open", sum),
            tx_open(&sig, &bdig).is_some(),
            want_ok,
        )?;
        n += 2;
    }
    Ok(n)
}

fn verify_txns(node: &Value) -> Result<(usize, BTreeMap<String, Vec<u8>>), String> {
    let mut n = 0;
    let mut wires = BTreeMap::new();
    for t in node.as_arr()? {
        let name = t.get("name")?.as_str()?;
        let start = t.get("start")?.as_u64()?;
        let level = t.get("level")?.as_u64()?;
        let sk = hex_decode_32(t.get("secret")?.as_str()?)?;
        let from = hex_decode_32(t.get("from")?.as_str()?)?;
        let next = hex_decode_32(t.get("next")?.as_str()?)?;
        let body = hex_decode(t.get("body_hex")?.as_str()?)?;
        let fields = TxFields {
            from,
            next,
            fees: t.get("fees")?.as_u64()?,
            work: t.get("work")?.as_u64()?,
            size: t.get("size")?.as_u64()?,
            salt: 0,
            body: &body,
        };
        let (salt, dig, sig, wire) = tx_sign(start, level, &sk, &fields);
        eq(
            &format!("tx[{}].salt", name),
            salt,
            t.get("salt")?.as_u64()?,
        )?;
        eq(
            &format!("tx[{}].wire_len", name),
            wire.len() as u64,
            t.get("wire_len")?.as_u64()?,
        )?;
        eq(
            &format!("tx[{}].digest", name),
            hex_encode(&dig).as_str(),
            t.get("digest")?.as_str()?,
        )?;
        eq(
            &format!("tx[{}].sign_sha3", name),
            hex_encode(&sha3_256(&sig)).as_str(),
            t.get("sign_sha3")?.as_str()?,
        )?;
        eq(
            &format!("tx[{}].open", name),
            tx_open(&sig, &dig),
            Some(from),
        )?;
        eq(
            &format!("tx[{}].tx_hash", name),
            hex_encode(&sha3_256(&wire)).as_str(),
            t.get("tx_hash")?.as_str()?,
        )?;
        wires.insert(name.to_string(), wire);
        n += 6;

        if let Ok(cn) = t.get("cross_network_check") {
            let signed_fields = TxFields {
                from,
                next,
                fees: fields.fees,
                work: fields.work,
                size: fields.size,
                salt,
                body: &body,
            };
            let head = tx_head(&signed_fields);
            let other = tx_digest(
                cn.get("start")?.as_u64()?,
                cn.get("level")?.as_u64()?,
                &head,
            );
            eq(
                &format!("tx[{}].cross.digest", name),
                hex_encode(&other).as_str(),
                cn.get("digest")?.as_str()?,
            )?;
            eq(
                &format!("tx[{}].cross.sum", name),
                digest_sum(&other),
                cn.get("digest_sum")?.as_u64()? as u32,
            )?;
            eq(
                &format!("tx[{}].cross.open", name),
                tx_open(&sig, &other).is_some(),
                cn.get("tx_open_valid")?.as_bool()?,
            )?;
            n += 3;
        }
    }
    Ok((n, wires))
}

fn verify_blocks(node: &Value, wires: &BTreeMap<String, Vec<u8>>) -> Result<usize, String> {
    let mut n = 0;
    for b in node.as_arr()? {
        let name = b.get("name")?.as_str()?;
        let prev = hex_decode_32(b.get("prev")?.as_str()?)?;
        let mine = hex_decode_32(b.get("mine")?.as_str()?)?;
        let mut txns = Vec::new();
        for tn in b.get("tx_names")?.as_arr()? {
            let k = tn.as_str()?;
            let w = wires
                .get(k)
                .ok_or_else(|| format!("unknown tx reference: {}", k))?;
            txns.push(w.clone());
        }
        let raw = block_bytes(
            &prev,
            b.get("time")?.as_u64()?,
            b.get("nonc")?.as_u64()?,
            &mine,
            &txns,
        );
        let (pack, hdr, core, bh) = block_head(&raw);
        eq(
            &format!("block[{}].size", name),
            raw.len() as u64,
            b.get("block_size")?.as_u64()?,
        )?;
        eq(&format!("block[{}].hdr_len", name), hdr.len(), 112)?;
        eq(
            &format!("block[{}].pack", name),
            hex_encode(&pack).as_str(),
            b.get("pack")?.as_str()?,
        )?;
        eq(
            &format!("block[{}].head_core", name),
            hex_encode(&core).as_str(),
            b.get("head_core")?.as_str()?,
        )?;
        eq(
            &format!("block[{}].head_hash", name),
            hex_encode(&bh).as_str(),
            b.get("head_hash")?.as_str()?,
        )?;
        n += 5;
    }
    Ok(n)
}

fn verify_diff(node: &Value) -> Result<usize, String> {
    let mut n = 0;
    for d in node.get("diff_at")?.as_arr()? {
        let lbl = d.get("label")?.as_str()?;
        let got = diff_at(
            d.get("start")?.as_u64()?,
            d.get("level")?.as_u64()?,
            d.get("height")?.as_u64()?,
            d.get("prev_time")?.as_u64()?,
        );
        eq(
            &format!("diff_at[{}].mant", lbl),
            got.mant,
            d.get("mant")?.as_u64()?,
        )?;
        eq(
            &format!("diff_at[{}].expo", lbl),
            got.expo,
            d.get("expo")?.as_i64()?,
        )?;
        eq(
            &format!("diff_at[{}].work", lbl),
            diff_work(got).to_string().as_str(),
            d.get("work")?.as_str()?,
        )?;
        n += 3;
    }

    for m in node.get("diff_meets")?.as_arr()? {
        let lbl = m.get("label")?.as_str()?;
        let d = diff_at(
            m.get("start")?.as_u64()?,
            m.get("level")?.as_u64()?,
            m.get("height")?.as_u64()?,
            m.get("prev_time")?.as_u64()?,
        );
        let h = hex_decode_32(m.get("hash")?.as_str()?)?;
        eq(
            &format!("diff_meets[{}]", lbl),
            diff_meets(d, &h),
            m.get("meets")?.as_bool()?,
        )?;
        n += 1;
    }
    Ok(n)
}

fn verify_rewards(node: &Value) -> Result<usize, String> {
    let mut n = 0;
    for r in node.as_arr()? {
        let h = r.get("height")?.as_u64()?;
        eq(
            &format!("reward[{}]", h),
            block_reward(h),
            r.get("reward")?.as_u64()?,
        )?;
        n += 1;
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::verify_suite;

    #[test]
    fn verify_all_da39497_vectors() {
        let src = include_str!("../vectors.json");
        let (target, checks) = verify_suite(src).expect("vector suite failed");
        assert_eq!(target, "kindelia/Kindelia@da39497");
        assert_eq!(checks, 98);
    }
}
