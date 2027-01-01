## bech32 — a port of the Rust `bech32` crate (rust-bitcoin/rust-bech32)
## to Nimony: BIP-173 Bech32 (with the bech32m constants not needed for
## the plain checksum) over 5-bit groups.
##
## - `bech32Encode*(hrp: string; data: openArray[byte]): string` —
##   lowercase output (the crate's `encode`); `bech32EncodeUpper*` for the
##   uppercase form (the crate's `encode_upper`). An invalid hrp yields "".
## - `bech32Decode*(s: string; hrp: var string; data: var seq[byte]): bool`
##   — charset map, checksum verify, case rules (all-lower or all-upper;
##   mixed rejected), 5-to-8 bit regrouping with strict padding.
## - `convertBits*(values; fromBits, toBits; pad; outp): bool` — the BIP's
##   generic regrouping helper, exported for segwit use.

const
  Bech32Charset* = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
  Bech32MaxLen = 90   # BIP-173 total string length limit
  Bech32ChecksumLen = 6

# ---------------------------------------------------------------------------
# Checksum machinery (BIP-173 checksum algorithm)
# ---------------------------------------------------------------------------

const gen0 = int(0x3b6a57b2)
const gen1 = int(0x26508e6d)
const gen2 = int(0x1ea119fa)
const gen3 = int(0x3d4233dd)
const gen4 = int(0x2a1462b3)
const mask26 = int(0x1ffffff)

proc bech32Polymod*(values: seq[int]): int =
  ## The polymod function over 5-bit values (residue 1 for valid strings).
  result = 1
  for v in values:
    let b = result shr 25
    result = ((result and mask26) shl 5) xor v
    if (b and 1) == 1:
      result = result xor gen0
    if ((b shr 1) and 1) == 1:
      result = result xor gen1
    if ((b shr 2) and 1) == 1:
      result = result xor gen2
    if ((b shr 3) and 1) == 1:
      result = result xor gen3
    if ((b shr 4) and 1) == 1:
      result = result xor gen4

proc hrpExpand(hrp: string): seq[int] =
  ## The hrp expanded into 5-bit values for the checksum.
  result = @[]
  for i in 0 ..< hrp.len:
    result.add int(ord(hrp[i]) shr 5)
  result.add 0
  for i in 0 ..< hrp.len:
    result.add int(ord(hrp[i]) and 31)

proc charsetDigit(c: char): int =
  ## The 5-bit value of a charset character, or -1 when invalid.
  result = -1
  for j in 0 ..< Bech32Charset.len:
    if c == Bech32Charset[j]:
      return j

proc charsetChar(d: int): char =
  cast[char](cast[uint8](Bech32Charset[d]))

# ---------------------------------------------------------------------------
# convert-bits helper (the BIP's generic regrouping, exported for segwit)
# ---------------------------------------------------------------------------

proc convertBits*(values: seq[int]; fromBits, toBits: int; pad: bool;
                  outp: var seq[int]): bool =
  ## Regroup a sequence of `fromBits`-wide values into `toBits`-wide
  ## values (the BIP-173 `convertbits` helper). With `pad` the final group
  ## is zero-padded (8-to-5 for encoding); without it, non-zero padding or
  ## an incomplete final group is rejected (5-to-8 for decoding).
  outp = @[]
  var acc = 0
  var bits = 0
  let maxv = (1 shl toBits) - 1
  let maxacc = (1 shl (fromBits + toBits - 1)) - 1
  for v in values:
    if v < 0 or (v shr fromBits) != 0:
      return false
    acc = ((acc shl fromBits) or v) and maxacc
    bits += fromBits
    while bits >= toBits:
      bits -= toBits
      outp.add (acc shr bits) and maxv
  if pad:
    if bits > 0:
      outp.add (acc shl (toBits - bits)) and maxv
    result = true
  else:
    if bits >= fromBits:
      return false
    if ((acc shl (toBits - bits)) and maxv) != 0:
      return false
    result = true

proc bytesToInts(data: openArray[byte]): seq[int] =
  result = @[]
  for i in 0 ..< data.len:
    result.add int(data[i])

# ---------------------------------------------------------------------------
# Encoding (the crate's `encode` / `encode_upper`)
# ---------------------------------------------------------------------------

proc validHrp(hrp: string): bool =
  ## 1..83 chars of ASCII [33, 126] (the crate's `Hrp::new` validation).
  result = hrp.len >= 1 and hrp.len <= 83
  if result:
    for i in 0 ..< hrp.len:
      let c = int(uint8(ord(hrp[i])))
      if c < 33 or c > 126:
        return false

proc toLowerAscii(s: string): string =
  result = ""
  for i in 0 ..< s.len:
    if s[i] >= 'A' and s[i] <= 'Z':
      result.add cast[char](cast[uint8](ord(s[i]) + 32))
    else:
      result.add s[i]

proc toUpperAscii(s: string): string =
  result = ""
  for i in 0 ..< s.len:
    if s[i] >= 'a' and s[i] <= 'z':
      result.add cast[char](cast[uint8](ord(s[i]) - 32))
    else:
      result.add s[i]

proc encodeRaw(hrp: string; data: openArray[byte]): string =
  result = ""
  var vals: seq[int] = @[]
  if not convertBits(bytesToInts(data), 8, 5, true, vals):
    return ""
  var combined = hrpExpand(hrp)
  for v in vals:
    combined.add v
  for i in 0 ..< Bech32ChecksumLen:
    combined.add 0
  let pm = bech32Polymod(combined) xor 1
  result.add hrp
  result.add '1'
  for v in vals:
    result.add charsetChar(v)
  for i in 0 ..< Bech32ChecksumLen:
    result.add charsetChar((pm shr (5 * (5 - i))) and 31)

proc bech32Encode*(hrp: string; data: openArray[byte]): string =
  ## Encode as a lowercase bech32 string (the crate's `encode`). The hrp
  ## is lowercased first; an invalid hrp (empty, > 83 chars, or chars
  ## outside ASCII 33..126) yields "".
  let lo = toLowerAscii(hrp)
  if not validHrp(lo):
    return ""
  result = encodeRaw(lo, data)

proc encodeRaw5(hrp: string; values: openArray[int]): string =
  ## Encode over ALREADY-5-bit values (the crate's `ToBase32`-fed path —
  ## this is what segwit addresses need: `[witness version] ++
  ## convertbits(program, 8, 5)`; see BIP-173's reference encode).
  var combined = hrpExpand(hrp)
  for v in values:
    combined.add v
  for i in 0 ..< Bech32ChecksumLen:
    combined.add 0
  let pm = bech32Polymod(combined) xor 1
  result = hrp
  result.add '1'
  for v in values:
    result.add charsetChar(v)
  for i in 0 ..< Bech32ChecksumLen:
    result.add charsetChar((pm shr (5 * (5 - i))) and 31)

proc bech32Encode5*(hrp: string; values: openArray[int]): string =
  ## Encode 5-bit values (0..31) directly as a lowercase bech32 string —
  ## the crate's `encode` over `ToBase32` data. Use this for segwit-style
  ## addresses where the witness version is a leading 5-bit value followed
  ## by the 8-to-5 regrouped program bytes (see tests for the BIP-173
  ## example).
  let lo = toLowerAscii(hrp)
  if not validHrp(lo):
    return ""
  for v in values:
    if v < 0 or v > 31:
      return ""
  result = encodeRaw5(lo, values)

proc bech32EncodeUpper*(hrp: string; data: openArray[byte]): string =
  ## Encode as an uppercase bech32 string (the crate's `encode_upper`).
  let up = toUpperAscii(hrp)
  if not validHrp(up):
    return ""
  var lower = encodeRaw(toLowerAscii(hrp), data)
  result = toUpperAscii(lower)

# ---------------------------------------------------------------------------
# Decoding (the crate's `decode` read side)
# ---------------------------------------------------------------------------

proc bech32Decode5*(s: string; hrp: var string; values: var seq[int]): bool =
  ## Decode a bech32 string into its hrp (lowercase) and 5-bit data
  ## values (checksum stripped). False when: a character is outside ASCII
  ## 33..126, the case is mixed, the string exceeds 90 chars, the hrp is
  ## invalid, a data character is not in the charset, or the checksum
  ## does not verify (the BIP-173 `bech32_decode` reference behavior).
  hrp = ""
  values = @[]
  if s.len < 8 or s.len > Bech32MaxLen:
    return false
  var hasLower = false
  var hasUpper = false
  for i in 0 ..< s.len:
    let c = int(uint8(ord(s[i])))
    if c < 33 or c > 126:
      return false
    if c >= ord('a') and c <= ord('z'):
      hasLower = true
    elif c >= ord('A') and c <= ord('Z'):
      hasUpper = true
  if hasLower and hasUpper:
    return false # mixed case
  let lo = toLowerAscii(s)
  var sep = -1
  for i in countdown(lo.len - 1, 0):
    if lo[i] == '1':
      sep = i
      break
  if sep < 1 or sep + 1 + Bech32ChecksumLen > lo.len:
    return false # empty hrp or checksum too short
  let hrp2 = lo[0 .. sep - 1]
  if not validHrp(hrp2):
    return false
  var vals: seq[int] = @[]
  for i in sep + 1 ..< lo.len:
    let d = charsetDigit(lo[i])
    if d < 0:
      return false
    vals.add d
  var combined = hrpExpand(hrp2)
  for v in vals:
    combined.add v
  if bech32Polymod(combined) != 1:
    return false
  hrp = hrp2
  for i in 0 ..< vals.len - Bech32ChecksumLen:
    values.add vals[i]
  result = true

proc bech32Decode*(s: string; hrp: var string; data: var seq[byte]): bool =
  ## Decode a bech32 string into its hrp (lowercase) and data bytes: the
  ## 5-bit payload regrouped 5-to-8 with strict padding validation. When
  ## the payload is not byte-aligned (the segwit address shape), the
  ## first payload value is taken as a leading byte (the witness version)
  ## and the rest is strictly converted — so
  ## `bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4` decodes to hrp "bc"
  ## and 21 bytes (version 0 + the 20-byte program).
  hrp = ""
  data = @[]
  var payload: seq[int] = @[]
  if not bech32Decode5(s, hrp, payload):
    return false
  var outInts: seq[int] = @[]
  if convertBits(payload, 5, 8, false, outInts):
    for v in outInts:
      data.add cast[byte](cast[uint8](v))
    return true
  if payload.len == 0:
    return false
  var rest: seq[int] = @[]
  for i in 1 ..< payload.len:
    rest.add payload[i]
  outInts = @[]
  if not convertBits(rest, 5, 8, false, outInts):
    return false
  data.add cast[byte](cast[uint8](payload[0]))
  for v in outInts:
    data.add cast[byte](cast[uint8](v))
  result = true
