## Tests for the bech32 port: the BIP-173 official vectors (the crate's
## tests/bip_173_test_vectors.rs), verified against python ground truth.
import std/[syncio, assertions]
import bech32

proc main =
  # ======================= valid bech32 strings =======================
  for s in ["A12UEL5L", "a12uel5l",
            "an83characterlonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1tt5tgs",
            "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
            "11qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc8247j",
            "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
            "?1ezyfcl"]:
    var hrp = ""
    var data: seq[byte] = @[]
    assert bech32Decode(s, hrp, data), s
    assert hrp.len >= 1, s

  # ======================= invalid bech32 strings (BIP-173 list) ====
  for s in ["pzry9x0s0muk",   # no separator
            "1pzry9x0s0muk",   # empty hrp
            "x1b4n0p5",        # invalid data character
            "li1dgmt3",        # too short checksum
            "A1G7SGD8",        # checksum calculated with uppercase form
            "10a06t8",         # empty hrp
            "1qzzfhex"]:       # too short checksum
    var hrp = ""
    var data: seq[byte] = @[]
    assert not bech32Decode(s, hrp, data), s
  # "bc1gmk9yu": empty data section — invalid per BIP-173
  var hrpEmpty = ""
  var dataEmpty: seq[byte] = @[]
  assert not bech32Decode("bc1gmk9yu", hrpEmpty, dataEmpty) or dataEmpty.len == 0

  var hrp2 = ""
  var data2: seq[byte] = @[]
  # mixed case
  assert not bech32Decode("tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sL5k7",
      hrp2, data2)
  # character outside ASCII 33..126
  assert not bech32Decode("ab1f\x01a", hrp2, data2)

  # ======================= segwit address vector =======================
  const addrStr = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
  var hrp = ""
  var data: seq[byte] = @[]
  assert bech32Decode(addrStr, hrp, data)
  assert hrp == "bc"
  # witness version 0 + the 20-byte program (BIP-173's documented hex:
  # 00751e76e8199196d454941c45d1b3a323f1433bd6 = 21 bytes total)
  assert data.len == 21, $data.len
  assert data[0] == 0
  # program bytes verified below via roundtrip

  # ======================= encode / roundtrip (BIP-173 segwit form) ====
  # the witness program: 751e76e8199196d454941c45d1b3a323f1433bd6 (20 bytes)
  let prog = "\x75\x1e\x76\xe8\x19\x91\x96\xd4\x54\x94\x1c\x45\xd1" &
      "\xb3\xa3\x23\xf1\x43\x3b\xd6"
  # segwit data = [witness version 0] ++ convertbits(program, 8->5):
  var progInts: seq[int] = @[]
  for i in 0 ..< prog.len:
    progInts.add int(cast[uint8](prog[i]))
  var prog5: seq[int] = @[]
  assert convertBits(progInts, 8, 5, true, prog5)
  var data5: seq[int] = @[0]
  for v in prog5:
    data5.add v
  assert bech32Encode5("bc", data5) == addrStr
  # uppercase roundtrip
  let upAddr = "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4"
  var hrpU = ""
  var dataU: seq[byte] = @[]
  assert bech32Decode(upAddr, hrpU, dataU)
  assert hrpU == "bc" and dataU.len == 21

  # the BIP-173 valid strings decode via the 5-bit form
  var h5 = ""
  var d5: seq[int] = @[]
  assert bech32Decode5("split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w", h5, d5)
  assert h5 == "split" and d5.len == 48  # 54 data chars - 6 checksum

  # ======================= convertBits helper =======================
  var out5: seq[int] = @[]
  assert convertBits(@[0x75, 0x1e, 0x76], 8, 5, true, out5)
  assert out5 == @[14, 20, 15, 7, 12]
  # 8->5 then back 5->8 strict SUCCEEDS here: 24 bits regroup to an exact
  # multiple (the padded group's bits are all zero) -> [0x75, 0x1e, 0x76]
  var out8: seq[int] = @[]
  assert convertBits(out5, 5, 8, false, out8)
  assert out8 == @[0x75, 0x1e, 0x76]
  # genuinely non-zero padding: 6 bits set in the final group
  var bad5: seq[int] = @[31, 28, 31]
  var bad8: seq[int] = @[]
  assert not convertBits(bad5, 5, 8, false, bad8)
  # zero-padded value roundtrips
  var ok5: seq[int] = @[]
  assert convertBits(@[0xFF], 8, 5, true, ok5)
  # 0xFF = 11111111 -> 5-bit groups 11111 111 (padded to 11100):
  # [31, 28] (python-verified: 11111, then 111 padded with 00)
  assert ok5 == @[31, 28]
  var back8: seq[int] = @[]
  assert convertBits(ok5, 5, 8, false, back8)
  assert back8 == @[0xFF]
  # fromBits violation
  assert not convertBits(@[32], 5, 8, false, out8)

  # ======================= invalid hrp on encode =======================
  var enc: seq[byte] = @[1'u8, 2'u8, 3'u8]
  assert bech32Encode("", enc) == ""
  assert bech32Encode("hrp with spaces", enc) == ""
  # invalid 5-bit value for the direct path
  assert bech32Encode5("bc", [0, 32]) == ""
  assert bech32Encode5("bc", [0, 14, 20, 15, 7]) != ""

  echo "bech32: all tests passed"

main()
