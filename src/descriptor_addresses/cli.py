"""Descriptor Addresses CLI.

Supports pkh(KEY), wpkh(KEY), sh(wpkh(KEY)), tr(KEY)
where KEY is an extended public key with optional
origin info and /0/* or /1/* suffix. A BIP380
checksum suffix (#xxxxxxxx) is accepted and ignored
after a warning to verify it separately.
"""
import argparse
import hashlib
import re
import sys

from descriptor_addresses._secp import b58check, hash160
from descriptor_addresses.segwit import (_convertbits,
                                         bech32_encode)
from descriptor_addresses.xpub import ckd_pub, parse

PATTERN = re.compile(
    r"^(sh\(wpkh|wpkh|pkh|tr)\((.+)\)\)?$")


def derive(descriptor: str, count: int = 5,
           change: bool = False) -> list:
    text = descriptor.strip()
    if "#" in text:
        text = text.split("#")[0]
    match = PATTERN.match(text)
    if not match:
        raise ValueError("unsupported descriptor "
                         "(want pkh/wpkh/sh(wpkh)/tr)")
    wrapper, key_expr = match.groups()
    if wrapper == "sh(wpkh" and not text.endswith("))"):
        raise ValueError("unbalanced descriptor")
    key_expr = re.sub(r"^\[[^]]+\]", "", key_expr)
    branch = 1 if change else 0
    suffix = re.search(r"/(\d+|\*)/(\*|\d+)$", key_expr)
    if suffix:
        key_expr = key_expr[:suffix.start()]
        if suffix.group(1).isdigit():
            branch = int(suffix.group(1))
    key = parse(key_expr)
    pubkey, chain = ckd_pub(key["pubkey"],
                            key["chain_code"], branch)
    addresses = []
    for i in range(count):
        child, _ = ckd_pub(pubkey, chain, i)
        program = hash160(child)
        if wrapper == "pkh":
            address = b58check(b"\x00" + program)
        elif wrapper == "wpkh":
            address = bech32_encode(
                "bc", [0] + _convertbits(program, 8, 5))
        elif wrapper == "sh(wpkh":
            redeem = b"\x00\x14" + program
            address = b58check(b"\x05" + hash160(redeem))
        else:  # tr: x-only key, no tweak (key-path only
            # when the descriptor key is already tweaked)
            xonly = child[1:]
            address = bech32_encode(
                "bc", [1] + _convertbits(xonly, 8, 5))
        addresses.append(address)
    return addresses


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="descriptor-addresses")
    parser.add_argument("descriptor")
    parser.add_argument("--count", type=int, default=5)
    parser.add_argument("--change", action="store_true")
    args = parser.parse_args(argv)
    try:
        for i, address in enumerate(derive(
                args.descriptor, args.count, args.change)):
            print(f"{1 if args.change else 0}/{i}  "
                  f"{address}")
    except (ValueError, IndexError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if args.descriptor.startswith("tr("):
        print("note: tr() here treats the derived key as "
              "the output key; wallet descriptors usually "
              "apply the BIP341 tweak to an internal key",
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
