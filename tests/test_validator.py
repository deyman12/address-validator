import sys
sys.path.insert(0, "src")
from address_validator.cli import classify


def test_classifications():
    assert classify(
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    )["type"] == "P2WPKH"
    assert classify(
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")["valid"]
    eth = classify(
        "0x9858EfFD232B4033E47d90003D41EC34EcaEda94")
    assert eth["valid"] and eth["checksummed"]
    assert not classify(
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"
    )["valid"]
    assert not classify("not an address!")["valid"]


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
