# bech32 — BIP-173 Bech32 for Nimony

![CI](https://github.com/NimCrates/bech32/actions/workflows/ci.yml/badge.svg)

A **Nimony** port of the Rust [`bech32`](https://crates.io/crates/bech32) crate. Built for **Nimony 6.0.0**
(commit `a02d1c5c4`, 2026-12-29). See [status.md](status.md) for what is ported and how it differs.

## Installation

```sh
nimble install https://github.com/NimCrates/bech32
# or, inside an Atlas workspace
atlas use https://github.com/NimCrates/bech32
```

Then add the package to Nimony's search path: `nimony c -p:"$(nimble path bech32)" app.nim`
(repeat `-p:` for each dependency).

## Dependencies

None.

## Development

```sh
nimble typecheck   # nimony check
nimble test        # test suite
nimble doctest     # run the examples below
nimble docs        # HTML docs in docs/
```

A port of the Rust `bech32` crate (rust-bitcoin/rust-bech32): the BIP-173
checksummed base-32 format used by Bitcoin SegWit addresses and Lightning
invoices, over 5-bit groups.

## Import

Each example imports what it needs — typically `import std/[syncio, assertions]`
for `echo`/`assert` plus `import bech32`. Every ```nim block in this file is a
complete, runnable program; `nimble doctest` compiles and runs them all.

## API

| Symbol | Kind | Description |
|---|---|---|
| `bech32Encode(hrp: string; data: openArray[byte]): string` | proc | Encode bytes as lowercase bech32 (`""` on invalid hrp) |
| `bech32EncodeUpper(hrp: string; data: openArray[byte]): string` | proc | The uppercase form (the crate's `encode_upper`) |
| `bech32Encode5(hrp: string; values: openArray[int]): string` | proc | Encode already-5-bit groups (the segwit path — an addition over the crate's public API, mirroring its internal witness layout) |
| `bech32Decode(s: string; hrp: var string; data: var seq[byte]): bool` | proc | Decode + verify checksum; regroups 5→8 bits. Case rules per BIP-173 (all-lower or all-upper, mixed rejected) |
| `bech32Decode5(s: string; hrp: var string; values: var seq[int]): bool` | proc | Decode to raw 5-bit groups (no regrouping) |
| `convertBits(values: seq[int]; fromBits, toBits: int; pad: bool; outp: var seq[int]): bool` | proc | The BIP's generic bit-regrouping helper |
| `bech32Polymod(values: seq[int]): int` | proc | The raw checksum accumulator |
| `Bech32Charset` | const | `"qpzry9x8gf2tvdw0s3jn54khce6mua7l"` |

Byte payloads are passed as `openArray[byte]` — build one from a string with a
`for` loop over its chars (see the examples).

## Example 1 — encode and decode roundtrip

```nim
import std/[syncio, assertions]
import bech32

proc toBytes(s: string): seq[byte] =
  result = @[]
  for c in s: result.add(byte(ord(c)))

# The leading bytes of the canonical BIP-173 example under hrp "test":
let s = bech32Encode("test", toBytes("\x75\x1e\x76\xe8\x19"))
echo s
assert s == "test1w508d6qepq2v7p"

var hrp = ""
var data: seq[byte] = @[]
assert bech32Decode(s, hrp, data)
assert hrp == "test"
assert data == toBytes("\x75\x1e\x76\xe8\x19")
echo "roundtrip example OK"
```

## Example 2 — the BIP-173 invalid-string list

```nim
import std/[syncio, assertions]
import bech32

# Strings the BIP itself calls invalid — each fails decode:
for s in ["pzry9x0s0muk",   # no separator character
          "1pzry9x0s0muk",  # empty hrp
          "x1b4n0p5",       # invalid data character
          "li1dgmt3",       # too short checksum
          "A1G7SGD8",       # checksum calculated with uppercase form
          "10a06t8"]:       # empty hrp
  var hrp = ""
  var data: seq[byte] = @[]
  assert not bech32Decode(s, hrp, data), s

# A valid one from the BIP-173 valid list:
var hrp2 = ""
var data2: seq[byte] = @[]
assert bech32Decode("abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw", hrp2, data2)
assert hrp2 == "abcdef"
echo "invalid-strings example OK"
```

## Example 3 — uppercase encoding and case rules

```nim
import std/[syncio, assertions]
import bech32

proc toBytes(s: string): seq[byte] =
  result = @[]
  for c in s: result.add(byte(ord(c)))

let low = bech32Encode("ab", toBytes("\x00\x01\x02"))
let up = bech32EncodeUpper("ab", toBytes("\x00\x01\x02"))
assert low == "ab1qqqsyy7f25k"      # lowercase form
assert up == "AB1QQQSYY7F25K"        # uppercase form

# Both all-lower and all-upper decode; a mixed-case string does not:
var hrp = ""
var data: seq[byte] = @[]
assert bech32Decode(low, hrp, data)
assert bech32Decode(up, hrp, data)
assert not bech32Decode(
    "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sL5k7",
    hrp, data)
echo "uppercase example OK"
```

## Example 4 — the segwit 5-bit path

```nim
import std/[syncio, assertions]
import bech32

# A witness program in 5-bit groups: version 0 + the 20-byte program
# of the canonical BIP-173 example address.
let prog = "\x75\x1e\x76\xe8\x19\x91\x96\xd4\x54\x94\x1c\x45\xd1" &
    "\xb3\xa3\x23\xf1\x43\x3b\xd6"
var byteInts: seq[int] = @[]
for c in prog: byteInts.add(int(ord(c)))
var ints: seq[int] = @[]
assert convertBits(byteInts, 8, 5, true, ints)
var values: seq[int] = @[0]   # witness version
for v in ints: values.add(v)

let address = bech32Encode5("bc", values)
assert address == "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"

# ...and decoding an address returns the 5-bit groups unchanged:
var hrp = ""
var back: seq[int] = @[]
assert bech32Decode5(address, hrp, back)
assert back == values
echo "segwit example OK"
```

## Notes

- Maximum length 90 characters, checksum length 6 — per BIP-173 limits.
- `bech32Encode5` is an addition over the Rust crate's public API (the crate
  reaches the same result internally); it exists so callers holding 5-bit
  witness data can skip the 8→5 regroup.
- See [status.md](status.md) for the full deviation list.

## Credits and license

Ported from [`bech32`](https://crates.io/crates/bech32); credit for the design belongs to its authors. The Nim port is by Ghazali.
License: `MIT`. See [LICENSE](LICENSE).
