"""AXMLPrinter on namespace URIs lxml rejects, against androguard 4.1.3.

androguard raises ValueError (``Invalid namespace URI``) on such a document.
androxide percent-encodes the URI instead, so its output must be exactly
androguard's output for the same document with the encoded URI written in.
"""

from urllib.parse import quote

import pytest
from loguru import logger

logger.disable("androguard")
from androguard.core.axml import AXMLPrinter as AgPrinter  # noqa: E402

from androxide.axml import AXMLPrinter  # noqa: E402

import apkbuild as b  # noqa: E402

TOOLS = "http://schemas.android.com/tools"
SAFE = "-._~:/?#[]@!$&'()*+,;=%"


def layout(android=b.NS_ANDROID, tools=TOOLS, attr_only=None):
    """android and tools declared on the root; attr_only is an attribute's
    namespace that no element declares."""
    x = b.Axml()
    x.start_ns("android", android)
    x.start_ns("tools", tools)
    x.start("LinearLayout", [(android, "orientation", b.INT_DEC, 1), (tools, "context", b.STRING, ".Main")])
    x.start("Button", [(android, "filterTouchesWhenObscured", b.BOOL, 0)]
            + ([(attr_only, "extra", b.STRING, "x")] if attr_only else []), ns=android)
    x.end("Button", ns=android)
    x.end("LinearLayout")
    x.end_ns("tools", tools)
    x.end_ns("android", android)
    return x.build()


def printed(printer):
    return printer.is_valid(), printer.is_packed(), printer.get_xml(), printer.get_xml(pretty=False)


@pytest.mark.parametrize(
    "where",
    [
        {"tools": "http://schemas.android.com/too\u200c\u200bls"},
        {"android": "http://schemas.android.com/apk/res/andr\u200coid"},
        {"android": "http://schemas.android.com/apk/res/an droid", "tools": "urn:té"},
    ],
    ids=["tools", "android", "both"],
)
def test_tampered_uri_prints_as_androguard_prints_it_encoded(where):
    with pytest.raises(ValueError, match="Invalid namespace URI"):
        AgPrinter(layout(**where))
    encoded = {k: quote(v, safe=SAFE) for k, v in where.items()}
    valid, packed, pretty, flat = printed(AXMLPrinter(layout(**where)))
    ag_valid, _, ag_pretty, ag_flat = printed(AgPrinter(layout(**encoded)))
    assert packed  # the repair is flagged, like androguard's own repairs
    assert (valid, pretty, flat) == (ag_valid, ag_pretty, ag_flat)


def test_valid_uris_are_untouched():
    # lxml checks only the URIs an element declares: an undeclared one used by
    # an attribute alone passes, in androguard too.
    attr_only = layout(attr_only="http://example.com/a\u200cb")
    for raw in (layout(), b.layout(), b.manifest(), b.packed(), attr_only):
        assert printed(AXMLPrinter(raw)) == printed(AgPrinter(raw))
