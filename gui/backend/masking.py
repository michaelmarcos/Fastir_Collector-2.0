"""
masking.py - pseudonymize client identifiers before the AI engine ships evidence
to a cloud LLM.

On IR engagements the evidence digest (see analysis.gather_evidence) carries data
a client may forbid leaving their environment: usernames, hostnames, internal IPs,
emails, user SIDs, and the odd secret pasted into a command line. This module
replaces those with stable placeholders ([user_1], [host_2], [ip_1] ...) so the
model never sees the real values, then reverses the substitution locally so the
analyst still reads real names in the report.

Design choices:
  * Pseudonymization, not redaction: the *same* real value always maps to the
    *same* token, so the model can still correlate an identifier across artifacts
    (the whole point of attack-chain analysis).
  * External IPs and domains are deliberately LEFT VISIBLE - they are usually the
    IOCs (C2, download hosts) and masking them would gut the analysis. Only
    internal/RFC1918/link-local/loopback addresses are masked.
  * Well-known principals and SIDs (NT AUTHORITY\\SYSTEM, S-1-5-18, ...) are
    allow-listed: not client-identifying, and analytically important.

This is a best-effort reducer of exposure, not a guarantee: free-text fields
(Recall OCR, timeline display text) can embed arbitrary PII no regex will catch.
For a hard confidentiality requirement, use a local LLM or the heuristic fallback.
"""
from __future__ import annotations

import re

try:
    from modern_collector import API_KEY_PATTERNS
except Exception:  # pragma: no cover - keep the masker usable in isolation
    API_KEY_PATTERNS = [
        ("OpenAI", "sk-proj-"), ("OpenAI", "sk-"), ("Anthropic", "sk-ant-"),
        ("AWS", "AKIA"), ("Google", "AIza"), ("HuggingFace", "hf_"),
        ("GitHub", "ghp_"), ("Slack", "xoxb-"),
    ]

# Principals/domains that identify the OS, not the client. Compared upper-cased.
# The DOMAIN\\user regex below forbids spaces (so it can't grab prose across a
# backslash), which means a two-word principal like "NT AUTHORITY\\SYSTEM" matches
# only its last word ("AUTHORITY"). We allow-list both the full names and those
# distinctive last words so OS principals pass through untouched.
_WELL_KNOWN_DOMAINS = {
    "NT AUTHORITY", "BUILTIN", "NT SERVICE", "WINDOW MANAGER", "FONT DRIVER HOST",
    "NT VIRTUAL MACHINE", "IIS APPPOOL",
    "AUTHORITY", "SERVICE", "MANAGER", "HOST", "MACHINE", "APPPOOL",
}
# Generic account/segment names that are not client-identifying.
_GENERIC_NAMES = {
    "public", "default", "default user", "all users", "administrator",
    "defaultuser0", "current", "system", "localservice", "local service",
    "networkservice", "network service", "guest", "administ~1",
}
_MIN_NAME_LEN = 3  # never sweep tokens shorter than this - too collision-prone

_SECRET_RE = re.compile(
    "|".join(re.escape(prefix) + r"[A-Za-z0-9_\-]{12,}"
             for _, prefix in sorted(API_KEY_PATTERNS, key=lambda p: -len(p[1])))
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_USERS_PATH_RE = re.compile(r"([A-Za-z]:\\Users\\)([^\\/,\s\"']+)", re.IGNORECASE)
# DOMAIN\user, no spaces/dots in either part so it can't grab prose across a '\'.
_DOMAIN_USER_RE = re.compile(r"(?<![\w\\.])([A-Za-z0-9][\w\-]{0,63})\\([A-Za-z0-9][\w\-$]{0,63})")
_UNC_RE = re.compile(r"\\\\([A-Za-z0-9][\w\-]{0,63})\\([^\\/,\s\"']+)")
_USER_SID_RE = re.compile(r"S-1-5-21-\d+-\d+-\d+-\d+")
_INTERNAL_IP_RE = re.compile(
    r"(?<![\w.])("
    r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|169\.254\.\d{1,3}\.\d{1,3}"
    r"|127\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r")(?![\w.])"
)


class Masker:
    """Stateful real<->placeholder mapper. Build one per analysis request."""

    def __init__(self):
        self._to_token: dict[str, str] = {}     # real value -> [cat_N]
        self._to_real: dict[str, str] = {}       # [cat_N] -> real value
        self._counters: dict[str, int] = {}
        self._usernames: set[str] = set()         # harvested, for the final sweep
        self._hostnames: set[str] = set()

    # -- placeholder bookkeeping -------------------------------------------- #

    def _token(self, category: str, real: str) -> str:
        if real in self._to_token:
            return self._to_token[real]
        n = self._counters.get(category, 0) + 1
        self._counters[category] = n
        token = f"[{category}_{n}]"
        self._to_token[real] = token
        self._to_real[token] = real
        return token

    @property
    def count(self) -> int:
        return len(self._to_real)

    # -- masking ------------------------------------------------------------ #

    def mask(self, text: str) -> str:
        # 1. secrets (do first: full replacement, before other patterns nibble them)
        text = _SECRET_RE.sub(lambda m: self._token("secret", m.group(0)), text)
        # 2. emails
        text = _EMAIL_RE.sub(lambda m: self._token("email", m.group(0)), text)
        # 3. user-profile paths: keep the path shape, mask only the name segment
        text = _USERS_PATH_RE.sub(self._sub_users_path, text)
        # 4. DOMAIN\user principals (allow-listed OS principals pass through)
        text = _DOMAIN_USER_RE.sub(self._sub_domain_user, text)
        # 5. UNC \\host\share -> keep the share, mask the host
        text = _UNC_RE.sub(self._sub_unc, text)
        # 6. real-account SIDs only
        text = _USER_SID_RE.sub(lambda m: self._token("sid", m.group(0)), text)
        # 7. internal IPs (externals stay visible)
        text = _INTERNAL_IP_RE.sub(lambda m: self._token("ip", m.group(1)), text)
        # 8. sweep every remaining literal occurrence of a harvested identifier
        text = self._sweep_harvested(text)
        return text

    def _sub_users_path(self, m: re.Match) -> str:
        prefix, name = m.group(1), m.group(2)
        if name.lower() in _GENERIC_NAMES or len(name) < _MIN_NAME_LEN:
            return m.group(0)
        self._usernames.add(name)
        return prefix + self._token("user", name)

    def _sub_domain_user(self, m: re.Match) -> str:
        domain, user = m.group(1), m.group(2)
        if domain.upper() in _WELL_KNOWN_DOMAINS:
            return m.group(0)
        out_domain = domain
        if domain.lower() not in _GENERIC_NAMES and len(domain) >= _MIN_NAME_LEN:
            self._hostnames.add(domain)
            out_domain = self._token("host", domain)
        out_user = user
        if user.lower() not in _GENERIC_NAMES and len(user) >= _MIN_NAME_LEN:
            self._usernames.add(user)
            out_user = self._token("user", user)
        return f"{out_domain}\\{out_user}"

    def _sub_unc(self, m: re.Match) -> str:
        host, share = m.group(1), m.group(2)
        if host.lower() in _GENERIC_NAMES or len(host) < _MIN_NAME_LEN:
            return m.group(0)
        self._hostnames.add(host)
        return f"\\\\{self._token('host', host)}\\{share}"

    def _sweep_harvested(self, text: str) -> str:
        # Replace bare occurrences of names/hosts we already tokenized elsewhere
        # (e.g. the "analyst" in "analyst,3,whoami"). Longest first so a name that
        # is a substring of another does not partially match.
        for real in sorted(self._usernames | self._hostnames, key=len, reverse=True):
            token = self._to_token.get(real)
            if not token:
                continue
            pattern = re.compile(r"(?<![A-Za-z0-9])" + re.escape(real) + r"(?![A-Za-z0-9])")
            text = pattern.sub(token, text)
        return text

    # -- unmasking ---------------------------------------------------------- #

    def unmask(self, text: str) -> str:
        for token, real in self._to_real.items():
            text = text.replace(token, real)
        return text

    def unmask_stream(self):
        """Coroutine-ish helper for unmasking a token stream.

        A placeholder like ``[user_1]`` can be split across two deltas, so we hold
        back any tail that could be the start of one. Feed deltas via .feed(chunk)
        and flush the remainder with .flush() at end of stream.
        """
        return _StreamUnmasker(self)


class _StreamUnmasker:
    def __init__(self, masker: Masker):
        self._masker = masker
        self._buf = ""

    def feed(self, chunk: str) -> str:
        self._buf += chunk
        # Emit everything up to the last '[' that has no closing ']' yet - that
        # tail might be a partial placeholder still arriving.
        open_idx = self._buf.rfind("[")
        if open_idx != -1 and "]" not in self._buf[open_idx:]:
            emit, self._buf = self._buf[:open_idx], self._buf[open_idx:]
        else:
            emit, self._buf = self._buf, ""
        return self._masker.unmask(emit)

    def flush(self) -> str:
        out = self._masker.unmask(self._buf)
        self._buf = ""
        return out


def mask_evidence(text: str) -> tuple[str, Masker]:
    """Convenience: mask a digest and return (masked_text, masker) for unmasking."""
    m = Masker()
    return m.mask(text), m
