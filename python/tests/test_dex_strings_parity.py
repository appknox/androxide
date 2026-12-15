"""DEX.get_strings() parity with androguard 4.1.3: synthetic DEX files
covering what real apps rarely have (string data no string_id points at,
non-ASCII, surrogate pairs, lone surrogates, undecodable bytes, a second
STRING_DATA_ITEM section, no map list), mutants of them, and every DEX of
each APK in $PARITY_APKS (both a standalone DEX() and AnalyzeAPK's)."""

import os
import random
import struct
import zlib

import pytest
from loguru import logger

logger.disable("androguard")

from androguard.core.apk import APK as AgAPK  # noqa: E402
from androguard.core.dex import DEX as AgDEX  # noqa: E402

import dexbuild as B  # noqa: E402
from androxide.dex import DEX  # noqa: E402
from androxide.misc import AnalyzeAPK  # noqa: E402

APKS = [p for p in os.environ.get("PARITY_APKS", "").split(":") if p]
STRING_DATA = 0x2002


def outcome(make, raw):
    """("ok", get_strings()) or ("err", exception type) for both loading and
    the call, so a DEX androguard rejects must be rejected here too."""
    try:
        d = make(raw)
    except Exception as e:  # noqa: BLE001
        return ("load-err",)
    try:
        return ("ok", d.get_strings())
    except Exception as e:  # noqa: BLE001
        return ("err", type(e).__name__)


def assert_same(raw, label):
    ag = outcome(AgDEX, raw)
    ours = outcome(DEX, raw)
    assert ag == ours, f"{label}: androguard={str(ag)[:300]} ours={str(ours)[:300]}"
    return ag[0] == "ok"


def with_strings(extra=(), **edits):
    """base_spec() plus `extra` strings (raw MUTF-8) in the string table."""
    spec = B.base_spec()
    spec["strings"] = spec["strings"] + list(extra)
    spec.update(edits)
    return spec


def unreferenced_tail(n):
    """Declare `n` more string_data items than string_ids exist: they are
    written right after the declared ones (inside the class_data that
    follows), which androguard parses back to back regardless."""
    def hook(entries, L):
        for e in entries:
            if e[0] == STRING_DATA:
                e[1] += n
    return hook


def second_section(entries, L):
    """A second STRING_DATA_ITEM entry (pointing at the last string only):
    androguard's get_strings() uses the first."""
    i = next(k for k, e in enumerate(entries) if e[0] == STRING_DATA)
    last = max(k for k in L if k.startswith("str") and k[3:].isdigit())
    entries.insert(i + 1, [STRING_DATA, 1, L[last]])


def no_map(buf, L):
    struct.pack_into("<I", buf, 0x34, 0)


CASES = {
    "base": with_strings(),
    "non-ascii": with_strings([b"caf\xc3\xa9", "日本語".encode(), b"\xc0\x80nul"]),
    "surrogate-pair": with_strings([b"\xed\xa0\xbd\xed\xb8\x80 emoji"]),
    "lone-surrogates": with_strings([b"\xed\xa0\x80", b"x\xed\xb0\x80y"]),
    "four-byte-utf8": with_strings([b"\xf0\x9f\x98\x80"]),
    "undecodable": with_strings([b"\xe2\x82", b"\xc3"]),
    "repr-quotes": with_strings([b"it's \"quoted\" \xc3", b"tab\t\\ \xe2\x82"]),
    "unreferenced-tail": with_strings(map_hook=unreferenced_tail(2)),
    "second-section": with_strings(map_hook=second_section),
    "no-map": with_strings(patch=no_map),
}


@pytest.mark.parametrize("name", sorted(CASES))
def test_synthetic(name):
    raw, _ = B.build(CASES[name])
    assert_same(raw, name)


def test_cases_exercise_what_they_name():
    ok = {n: outcome(AgDEX, B.build(s)[0]) for n, s in CASES.items()}
    assert ok["base"][0] == "ok"
    assert any(s.startswith("ANDROGUARD[INVALID_STRING]") for s in ok["undecodable"][1])
    assert len(ok["unreferenced-tail"][1]) == len(ok["base"][1]) + 2
    assert ok["no-map"][0] != "ok"


def mutate(raw: bytes, end: int, rng: random.Random) -> bytes:
    """Byte and u32 edits between the header and the map list. The map is
    left alone: a string_data count past the end of the file never returns
    in androguard (read_null_terminated_string loops at EOF)."""
    b = bytearray(raw)
    for _ in range(rng.randint(1, 6)):
        if rng.random() < 0.5:
            b[rng.randrange(0x70, end)] = rng.randrange(256)
        else:
            at = rng.randrange(0x70, end - 4)
            struct.pack_into("<I", b, at, rng.choice([0, 1, 0x7F, 0x80, 0xFFFF, len(b), 0xFFFFFFFF]))
    struct.pack_into("<I", b, 8, zlib.adler32(bytes(b[12:])))
    return bytes(b)


def test_mutants():
    rng = random.Random(int(os.environ.get("DEX_STRINGS_MUTANT_SEED", "413")))
    n = int(os.environ.get("DEX_STRINGS_MUTANTS", "400"))
    seeds = [(raw, L["map"]) for raw, L in (B.build(s) for s in CASES.values())]
    loaded = 0
    for i in range(n):
        raw, end = rng.choice(seeds)
        loaded += assert_same(mutate(raw, end, rng), f"mutant {i}")
    assert loaded > 0


@pytest.mark.skipif(not APKS, reason="set PARITY_APKS")
@pytest.mark.parametrize("path", APKS)
def test_apk(path):
    ag = [AgDEX(raw).get_strings() for raw in AgAPK(path).get_all_dex()]
    _, dexes, _ = AnalyzeAPK(path)
    assert [d.get_strings() for d in dexes] == ag
