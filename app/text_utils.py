"""Helpers for armored PGP text that was copied from JSON, URLs, or chat apps."""

from urllib.parse import unquote


def normalize_armored_pgp_text(s: str) -> str:
    """
    Fix common copy-paste issues:
    - Literal backslash-n (JSON string escapes) instead of real newlines
    - Percent-encoding (%0A) from URLs or form encoding
    """
    s = s.strip()
    if not s:
        return s
    if "%" in s:
        s = unquote(s, safe="+")
    if "\\n" in s or "\\r" in s:
        s = (
            s.replace("\\r\\n", "\n")
            .replace("\\n", "\n")
            .replace("\\r", "\n")
        )
    return s
