# kindelia-vectors

Deterministic test vectors and a zero-dependency Rust verifier for the
frozen cryptographic and wire-format primitives in Kindelia's `SPEC.md`.

All expected values in `vectors.json` were cross-checked byte-for-byte
against `kindelia/Kindelia` (`clang/`) at commit `da39497` (`BLOCK_TIME = 4 s`,
`BLOCK_WORK = 2^24`). This crate was
rewritten from an earlier prototype verification script into dependency-free
Rust so independent client implementations can link or inspect the
primitives directly. No code is copied from `kindelia/Kindelia`.

## Coverage

| Domain | Scope | Checks |
| --- | --- | ---: |
| SHA3-256 (`SPEC.md` s2) | lengths `0, 1, 32, 33, 40, 56, 135, 136, 137, 1024` | 10 |
| Wallet derivation (`SPEC.md` s10) | `H(seed \| start \| level \| n)` and `sign_key` (`n = 0, 1`) | 4 |
| Constant-sum WOTS (`SPEC.md` s4) | `sign_part`, `0x00`/`0xff` endpoints, `4079`/`4081` `tx_open` guard | 14 |
| Transactions (`SPEC.md` s7) | wire encoding, `(start, level)` binding, salt search, cross-net check | 15 |
| Blocks and headers (`SPEC.md` s9) | `pack`, 112-byte `Head`, `head_core`, `head_hash` (0-tx and 1-tx, 4 s step) | 10 |
| ASERT difficulty and PoW (`SPEC.md` s9) | `BLOCK_TIME = 4 s` signed trunc-toward-zero (`+3s`/`-3s`), `r = 0/1023`, `expo < 0`, `expo > 116` cap, 256-bit boundaries | 39 |
| Block reward (`SPEC.md` s9) | halving boundaries through era 64 | 6 |

## Usage

Requires only `rustc` and `cargo` (`[dependencies]` is empty):

```sh
cargo test --release
cargo run --release
```

Pass an alternate JSON file path as the first argument to `cargo run --release -- path/to/vectors.json`. Exit code is `0` on full match and `1` on mismatch.

## Notes

- Wire integers are 64-bit unsigned little-endian.
- PoW hashes are interpreted as 256-bit unsigned little-endian integers for `hash * difficulty < 2^256`.
- ASERT `diff_at` uses `BLOCK_TIME = 4` seconds with signed division truncated toward zero (`((prev_time - start) / 4)`), matching both `clang/block.c` and `bend/block.bend`.
- `tx_open` rejects digests whose 32 bytes do not sum to `4080` before running WOTS opening (`clang/tx.c` and `bend/tx.bend`).
- The SHA3-256 length suite uses the input byte pattern `(i * 37 + 13) & 0xff`.

## License

MIT.
