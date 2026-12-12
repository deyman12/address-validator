"""Address Validator CLI."""
import argparse
import hashlib
import sys

from address_validator._keccak import keccak256
from address_validator.segwit import (CHARSET, _convertbits,
                                      _hrp_expand, _polymod)

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZ" \
      "abcdefghijkmnopqrstuvwxyz"


def b58decode(text):
    value = 0
    for char in text:
        if char not in B58:
            raise ValueError("not base58")
        value = value * 58 + B58.index(char)
    raw = value.to_bytes((value.bit_length() + 7) // 8,
                         "big")
    pad = len(text) - len(text.lstrip("1"))
    return b"\x00" * pad + raw


def b58check_ok(text):
    raw = b58decode(text)
    payload, checksum = raw[:-4], raw[-4:]
    expect = hashlib.sha256(hashlib.sha256(
        payload).digest()).digest()[:4]
    return payload if checksum == expect else None


def bech32_ok(text):
    pos = text.rfind("1")
    if pos < 1:
        return None
    hrp, body = text[:pos], text[pos + 1:]
    try:
        values = [CHARSET.index(c) for c in body]
    except ValueError:
        return None
    if _polymod(_hrp_expand(hrp) + values) != 1:
        # bech32m constant for taproot
        if _polymod(_hrp_expand(hrp) + values) != 0x2bc830a3:
            return None
    return hrp, values[:-6]


def classify(address: str) -> dict:
    a = address.strip()
    if a.startswith("0x") and len(a) == 42:
        body = a[2:]
        try:
            int(body, 16)
        except ValueError:
            return {"valid": False, "chain": "ethereum"}
        checksummed = body != body.lower() and \
            body != body.upper()
        ok = True
        if checksummed:
            digest = keccak256(body.lower().encode()).hex()
            expect = "".join(
                c.upper() if int(digest[i], 16) >= 8 else c
                for i, c in enumerate(body.lower()))
            ok = expect == body
        return {"valid": ok, "chain": "ethereum/evm",
                "type": "account",
                "checksummed": checksummed}
    if a.startswith(("bc1", "tb1", "ltc1")):
        result = bech32_ok(a)
        if not result:
            return {"valid": False, "chain": "bitcoin"}
        hrp, data = result
        program = bytes(_convertbits(data[1:], 5, 8,
                                     pad=False))
        kind = {(0, 20): "P2WPKH", (0, 32): "P2WSH",
                (1, 32): "P2TR"}.get((data[0],
                                      len(program)),
                                     "witness")
        chain = {"bc": "bitcoin", "tb": "bitcoin-testnet",
                 "ltc": "litecoin"}[hrp]
        return {"valid": True, "chain": chain, "type": kind}
    if a.startswith("cosmos1"):
        result = bech32_ok(a)
        return {"valid": bool(result), "chain": "cosmos",
                "type": "account"}
    if a.startswith("4") and len(a) == 95:
        return {"valid": True, "chain": "monero",
                "type": "standard (length check only)"}
    if a.startswith("8") and len(a) == 95:
        return {"valid": True, "chain": "monero",
                "type": "subaddress (length check only)"}
    try:
        payload = b58check_ok(a)
    except (ValueError, IndexError):
        payload = None
    if payload:
        version = payload[0]
        kinds = {
            0x00: ("bitcoin", "P2PKH"),
            0x05: ("bitcoin", "P2SH"),
            0x6F: ("bitcoin-testnet", "P2PKH"),
            0xC4: ("bitcoin-testnet", "P2SH"),
            0x30: ("litecoin", "P2PKH"),
            0x32: ("litecoin", "P2SH"),
            0x41: ("tron", "account"),
            0x1C: ("zcash", "transparent"),
        }
        if version in kinds:
            chain, kind = kinds[version]
            return {"valid": True, "chain": chain,
                    "type": kind}
        if a.startswith("r") and len(payload) == 21:
            return {"valid": True, "chain": "xrp",
                    "type": "account"}
    try:
        raw = b58decode(a)
        if len(raw) == 32:
            return {"valid": True, "chain": "solana",
                    "type": "account (no checksum in "
                            "format)"}
    except (ValueError, IndexError):
        pass
    return {"valid": False, "chain": "unknown"}


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="address-validator")
    parser.add_argument("addresses", nargs="+")
    args = parser.parse_args(argv)
    status = 0
    for address in args.addresses:
        result = classify(address)
        print(f"{address}  ->  "
              f"{'valid' if result['valid'] else 'INVALID'}"
              f"  {result['chain']}  "
              f"{result.get('type', '')}")
        status |= 0 if result["valid"] else 1
    return status


if __name__ == "__main__":
    raise SystemExit(main())
