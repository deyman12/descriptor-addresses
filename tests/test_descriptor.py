import sys
sys.path.insert(0, "src")
from descriptor_addresses.cli import derive

ZPUB = ("zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4w"
        "AcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDt"
        "KsAYz2oz2AGutZYs")


def test_wpkh_descriptor():
    addresses = derive(f"wpkh({ZPUB}/0/*)", 2)
    assert addresses[0] == \
        "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
    assert addresses[1].startswith("bc1q")


def test_origin_and_checksum_stripped():
    addresses = derive(
        f"wpkh([73c5da0a/84h/0h/0h]{ZPUB}/0/*)#abcd1234",
        1)
    assert addresses[0].startswith("bc1q")


if __name__ == "__main__":
    import traceback
    failed = 0
    for _name, _fn in sorted(globals().items()):
        if _name.startswith("test_") and callable(_fn):
            try:
                _fn()
                print(f"PASS {_name}")
            except Exception:
                failed += 1
                traceback.print_exc()
    raise SystemExit(1 if failed else 0)
