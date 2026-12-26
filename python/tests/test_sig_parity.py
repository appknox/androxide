"""sig_cases.py live against androguard 4.1.3."""

import logging

import pytest

pytest.importorskip("androguard")

from loguru import logger  # noqa: E402

logger.disable("androguard")

from androguard.misc import AnalyzeAPK as AgAnalyzeAPK  # noqa: E402

import androxide  # noqa: E402
import dup_cases  # noqa: E402
import sig_cases as K  # noqa: E402
from androxide.misc import AnalyzeAPK  # noqa: E402


def test_live():
    logging.disable(logging.WARNING)
    raw = K.strings_apk()
    assert K.rs_strings(androxide.Apk.from_bytes(raw)) == K.ag_strings(AgAnalyzeAPK(raw, raw=True)[2])
    raw = K.arrow_apk()
    assert K.rs_arrow(androxide.Apk.from_bytes(raw)) == K.ag_arrow(AgAnalyzeAPK(raw, raw=True)[2])
    logging.disable(logging.NOTSET)


@pytest.mark.parametrize("name", list(K.NAMES))
def test_names_live(name):
    logging.disable(logging.WARNING)
    raw = K.NAMES[name]()
    expected = dup_cases.ag_views(AgAnalyzeAPK(raw, raw=True)[2])
    dx = AnalyzeAPK(raw, raw=True)[2]
    assert dup_cases.rs_views(androxide.Apk.from_bytes(raw), dx) == expected
    logging.disable(logging.NOTSET)
