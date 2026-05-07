import re

# ---------------------------------------------------------------------------
# Helper methods
# ---------------------------------------------------------------------------


def string_to_list(string: str) -> list[str]:
    return [item.strip() for item in string.split(",") if item.strip()]


def estimate_charset(passwords: list[str]) -> int:
    """Estimate effective charset size from sample passwords."""
    charset = 0
    combined = "".join(passwords)
    if re.search(r"[a-z]", combined):
        charset += 26
    if re.search(r"[A-Z]", combined):
        charset += 26
    if re.search(r"[0-9]", combined):
        charset += 10
    if re.search(r"[^a-zA-Z0-9]", combined):
        charset += 32
    return max(charset, 2)


def search_strings(strings: list[str], patterns: list[str]) -> list[str]:
    """Return strings that match any of the given regex patterns."""
    matched = []
    for s in strings:
        for pattern in patterns:
            if re.search(pattern, s, re.IGNORECASE):
                matched.append(s[:80])
                break
    return matched[:10]
