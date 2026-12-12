"""Xpub Toolkit CLI: watch-only derivation, offline.

info:     depth, fingerprint, key type
derive:   first N receive/change addresses
convert:  xpub <-> ypub <-> zpub (same key, new label)
"""
import argparse
import hashlib
import hmac as hmac_mod
import sys

from descriptor_addresses._secp import (N, P, b58check, hash160,
                                point_add, point_mul)
from descriptor_addresses.segwit import _convertbits, bech32_encode

VERSIONS = {
    bytes.fromhex("0488b21e"): ("xpub", "legacy"),
    bytes.fromhex("049d7cb2"): ("ypub", "nested-segwit"),
    bytes.fromhex("04b24746"): ("zpub", "segwit"),
    bytes.fromhex("043587cf"): ("tpub", "legacy-testnet"),
    bytes.fromhex("044a5262"): ("upub", "nested-testnet"),
    bytes.fromhex("045f1cf6"): ("vpub", "segwit-testnet"),
}
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZ" \
      "abcdefghijkmnopqrstuvwxyz"


def b58decode(text: str) -> bytes:
    value = 0
    for char in text:
        value = value * 58 + B58.index(char)
    raw = value.to_bytes((value.bit_length() + 7) // 8,
                         "big")
    pad = len(text) - len(text.lstrip("1"))
    return b"\x00" * pad + raw


def parse(text: str) -> dict:
    raw = b58decode(text)
    payload, checksum = raw[:-4], raw[-4:]
    expect = hashlib.sha256(
        hashlib.sha256(payload).digest()).digest()[:4]
    if checksum != expect or len(payload) != 78:
        raise ValueError("not a valid extended public key")
    version = payload[:4]
    if version not in VERSIONS:
        raise ValueError("unknown extended-key version "
                         "(private keys are not accepted)")
    return {
        "version": version,
        "name": VERSIONS[version][0],
        "kind": VERSIONS[version][1],
        "depth": payload[4],
        "parent_fingerprint": payload[5:9].hex(),
        "child_number": int.from_bytes(payload[9:13], "big"),
        "chain_code": payload[13:45],
        "pubkey": payload[45:78],
        "payload": payload,
    }


def fingerprint(pubkey: bytes) -> str:
    return hash160(pubkey)[:4].hex()


def _point(pubkey: bytes):
    x = int.from_bytes(pubkey[1:], "big")
    y = pow((pow(x, 3, P) + 7) % P, (P + 1) // 4, P)
    if (y & 1) != (pubkey[0] & 1):
        y = P - y
    return x, y


def _compress(point) -> bytes:
    return bytes([2 | (point[1] & 1)]) + \
        point[0].to_bytes(32, "big")


def ckd_pub(pubkey: bytes, chain_code: bytes, index: int):
    if index >= 0x80000000:
        raise ValueError("hardened derivation needs the "
                         "private key")
    data = pubkey + index.to_bytes(4, "big")
    digest = hmac_mod.new(chain_code, data,
                          hashlib.sha512).digest()
    tweak = int.from_bytes(digest[:32], "big")
    if tweak >= N:
        raise ValueError("invalid tweak (astronomically "
                         "unlikely)")
    child = point_add(point_mul(tweak), _point(pubkey))
    return _compress(child), digest[32:]


def address(kind: str, pubkey: bytes) -> str:
    program = hash160(pubkey)
    if kind.startswith("legacy"):
        version = b"\x6f" if "testnet" in kind else b"\x00"
        return b58check(version + program)
    hrp = "tb" if "testnet" in kind else "bc"
    if kind.startswith("nested"):
        redeem = b"\x00\x14" + program
        version = b"\xc4" if "testnet" in kind else b"\x05"
        return b58check(version + hash160(redeem))
    return bech32_encode(hrp, [0] + _convertbits(
        program, 8, 5))


def main(argv=None):
    parser = argparse.ArgumentParser(prog="xpub-toolkit")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("info", "derive", "convert"):
        p = sub.add_parser(name)
        p.add_argument("key")
    sub.choices["derive"].add_argument(
        "--count", type=int, default=5)
    sub.choices["derive"].add_argument(
        "--change", action="store_true")
    sub.choices["convert"].add_argument(
        "--to", choices=["xpub", "ypub", "zpub",
                         "tpub", "upub", "vpub"],
        required=True)
    args = parser.parse_args(argv)
    try:
        key = parse(args.key)
    except (ValueError, IndexError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if args.cmd == "info":
        print(f"type               {key['name']} "
              f"({key['kind']})")
        print(f"depth              {key['depth']}")
        print(f"parent fingerprint "
              f"{key['parent_fingerprint']}")
        print(f"child number       {key['child_number']}")
        print(f"fingerprint        "
              f"{fingerprint(key['pubkey'])}")
        return 0
    if args.cmd == "convert":
        target = next(v for v, (name, _) in
                      VERSIONS.items() if name == args.to)
        print(b58check(target + key["payload"][4:]))
        return 0
    branch = 1 if args.change else 0
    pubkey, chain = ckd_pub(key["pubkey"],
                            key["chain_code"], branch)
    for i in range(args.count):
        child, _ = ckd_pub(pubkey, chain, i)
        print(f"{branch}/{i}  "
              f"{address(key['kind'], child)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
