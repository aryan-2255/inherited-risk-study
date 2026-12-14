import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))


def load(path):
    return json.loads((ROOT / path).read_text())


def cached_answer(kind, key):
    """A cached API answer from data/raw. Fails instead of fetching or writing."""
    import hashlib
    path = ROOT / "data" / "raw" / kind / (hashlib.sha1(key.encode()).hexdigest() + ".json")
    if not path.exists():
        raise AssertionError(f"no cached answer for {kind} {key}")
    return json.loads(path.read_text())["data"]
