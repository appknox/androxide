"""Loading a DEX measures CPython's nesting budget (``_agerr.c_units()``)
without crashing the interpreter, on every Python androxide supports
(3.10+), not only on 3.12+ with its separate C recursion limit. Each check
runs in a child process, so a crash fails the test instead of pytest."""

import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _run(code):
    return subprocess.run([sys.executable, "-c", code], cwd=HERE,
                          capture_output=True, text=True, timeout=120)


def test_c_units_returns_without_crashing():
    r = _run("from androxide import _agerr; print(_agerr.c_units())")
    assert r.returncode == 0, (r.returncode, r.stderr[-2000:])
    assert int(r.stdout) > 0


def test_c_units_keeps_the_recursion_limit():
    r = _run("import sys; from androxide import _agerr; sys.setrecursionlimit(1234); "
             "_agerr.c_units(); print(sys.getrecursionlimit())")
    assert r.returncode == 0, (r.returncode, r.stderr[-2000:])
    assert int(r.stdout) == 1234


def test_dex_loads_without_crashing():
    r = _run("import dexobj_cases as K; from androxide.dex import DEX; "
             "print(len(DEX(K.F.dex([K.cls('Lcom/t/A;')])).get_classes()))")
    assert r.returncode == 0, (r.returncode, r.stderr[-2000:])
    assert int(r.stdout) == 1


def test_recursion_recipe_messages():
    """A Recursion recipe flagged `calling` (the counter ran out in a call
    into C, before CPython 3.12) gets that RecursionError message."""
    from androxide import _agerr

    plain = _agerr.make(("Recursion", False))
    calling = _agerr.make(("Recursion", True))
    assert type(plain) is RecursionError and plain.args == ("maximum recursion depth exceeded",)
    assert type(calling) is RecursionError
    assert calling.args == ("maximum recursion depth exceeded while calling a Python object",)


def test_budget_counts_frames_and_instantiations():
    """budget() is relative to the frame it's given: one frame further
    down costs a frame, an instantiation one frame down a frame and its
    class call (3.12+: two C units)."""
    from androxide import _agerr

    here = sys._getframe(0)

    def inner():
        return _agerr.budget(sys._getframe(1)), _agerr.budget(sys._getframe(0))

    outer_b, inner_b = inner()
    down = _agerr.budget(here, frames=1)
    inst = _agerr.budget(here, frames=1, insts=1)
    if sys.version_info >= (3, 12):
        assert set(outer_b) == {"max_depth", "c_budget"}
        assert inner_b["max_depth"] == outer_b["max_depth"] - 1 == down["max_depth"]
        assert inst["c_budget"] == down["c_budget"] - 2
    else:
        assert set(outer_b) == {"shared_budget"}
        assert inner_b["shared_budget"] == outer_b["shared_budget"] - 1 == down["shared_budget"]
        assert inst["shared_budget"] == down["shared_budget"] - 1
