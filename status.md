# bech32 — port of the Rust `bech32` crate (rust-bitcoin/rust-bech32)

> Compiler: Nimony 6.0.0 (commit `a02d1c5c4`, 2026-12-29). Usage and API: [README.md](README.md).

BIP-173 Bech32: the checksummed base-32 format over 5-bit groups used by
Bitcoin SegWit addresses (and, with a variant checksum, by Lightning
invoices). This port covers the plain BIP-173 checksum, encode/decode over
bytes, the 5-bit-group form, and the `convertBits` regrouping helper.

## What's ported

- `bech32Encode` / `bech32EncodeUpper` — encode with the lowercase/uppercase
  output form (the crate's `encode` / `encode_upper`); invalid hrp yields `""`.
- `bech32Decode` — charset mapping, checksum verification, the BIP-173 case
  rules (all-lower or all-upper accepted, mixed rejected; out-of-range ASCII
  rejected), 5→8 bit regrouping with strict padding, 90-character length cap.
- `bech32Encode5` / `bech32Decode5` — the 5-bit-group forms.
  **`bech32Encode5` is an addition over the crate's public API**: the crate
  only encodes 8-bit bytes publicly (its segwit `ToByteArray` path builds the
  `[witness version] ++ convertBits(program)` layout internally). This port
  exposes the 5-bit entry point so callers holding witness data skip the
  regroup.
- `convertBits` — the BIP's generic bit-regrouping helper (strict padding:
  non-zero padding rejected on the toBits side when `pad=false`).
- `bech32Polymod` — the raw checksum accumulator, exported for reuse.
- The segwit address roundtrip: `bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4`
  encodes from `[0] ++ convertBits(program, 8→5)` via `bech32Encode5` and
  decodes back through `bech32Decode5` (asserted in the tests).

## Tests

`tests/test_bech32.nim` — the BIP-173 official vector list (the crate's
`bip_173_test_vectors.rs`): all 7 valid strings, the full invalid list
(no separator / empty hrp / bad charset char / short checksum / mixed case /
control character), the segwit address roundtrip in both cases, the
`convertBits` vector set (all python-verified), and invalid-hrp encode
rejections.

## Deviations from the crate

- Errors as `bool`/`""` instead of `Result`; out-params instead of tuples.
- No `bech32m` variant (the second checksum constant set used by Lightning
  addresses) — plain BIP-173 only.
- No `UncheckedHrpstring`/`FiniteBytes` incremental API; no `nochecksum`
  module — one-shot encode/decode only.
- The 90-char length cap is enforced at decode and by construction at encode
  (invalid hrp rejected up front; the crate checks data part sizes similarly).
- Implementation detail: the charset digit lookup is a linear scan of the
  32-character alphabet (the crate's tables are precomputed maps); both agree
  on every vector.
