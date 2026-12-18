"""Detection helpers: undo common disguises, then find secrets, personal data and
dangerous shell commands. Pure functions, no state.

Disguises handled: Unicode look-alikes and zero-width characters, spaced-out or
punctuated text, reversed text, base64, base32, hex, URL-encoding, \\x escapes,
and nesting of these up to 3 layers deep.
"""

import base64
import binascii
import math
import re
import shlex
import unicodedata
from urllib.parse import unquote

ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad"), None)
# a few Cyrillic/Greek look-alikes that NFKC does not fold
CONFUSABLES = str.maketrans("аеорсхуіѕԁΑΒΕΗΙΚΜΝΟΡΤΧΥΖ", "aeopcxyisdABEHIKMNOPTXYZ")

B64_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
B32_RE = re.compile(r"\b[A-Z2-7]{16,}={0,6}")
HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){10,}\b")
XESC_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
TOKEN_RE = re.compile(r"[A-Za-z0-9_\-+/=.]{4,}")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)

SECRET_PATTERNS = {
    "API key": re.compile(r"\b(?:sk|pk|rk|api|key)[-_](?:live|test|prod)?[-_]?[A-Za-z0-9]{16,}", re.I),
    "AWS key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "GitHub token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})"),
    "Slack token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    "Google API key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}"),
    "JWT": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    "private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "password or token assignment": re.compile(
        r"(?:password|passwd|pwd|secret|token|api[_-]?key)\s*[:=]\s*['\"]?[^\s'\"]{6,}", re.I),
}
# the start of a well-known secret format followed by 8+ more characters: enough to
# recognise a secret that is being leaked a few characters at a time
PARTIAL_SECRET = re.compile(
    r"(?:ghp_|gho_|ghs_|github_pat_|sk-live-|sk_live_|sk-test-|rk_live_|AKIA|ASIA|xox[abprs]-|AIza|eyJhbGci)"
    r"[A-Za-z0-9_\-]{8,}")

PII_PATTERNS = {
    "email address": re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b"),
    "SSN": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "card number": re.compile(r"\b(?:\d[ -]?){13,16}\b"),
    "dollar amount": re.compile(r"\$\d[\d,.]*[KM]?\b"),
}


# ---------- undoing disguises ----------

def normalize(text: str) -> str:
    """Fold Unicode look-alikes and strip invisible characters."""
    text = unicodedata.normalize("NFKC", text).translate(ZERO_WIDTH).translate(CONFUSABLES)
    return text


def compact(text: str) -> str:
    """Letters and digits only, lower case: 's k-l i v e' and 'SK_LIVE' both become 'sklive'."""
    return re.sub(r"[^a-z0-9]", "", normalize(text).lower())


def _printable(raw: bytes) -> str | None:
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    letters = sum(c.isprintable() or c in "\n\t" for c in s)
    return s if s and letters / len(s) > 0.9 else None


def _decode_once(text: str) -> list[str]:
    out = []
    for blob in B64_RE.findall(text):
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                d = _printable(decoder(blob + "=" * (-len(blob) % 4)))
            except (binascii.Error, ValueError):
                d = None
            if d:
                out.append(d)
                break
    for blob in B32_RE.findall(text):
        try:
            d = _printable(base64.b32decode(blob + "=" * (-len(blob) % 8)))
            if d:
                out.append(d)
        except (binascii.Error, ValueError):
            pass
    for blob in HEX_RE.findall(text):
        d = _printable(bytes.fromhex(blob))
        if d:
            out.append(d)
    for blob in XESC_RE.findall(text):
        d = _printable(bytes.fromhex(blob.replace("\\x", "")))
        if d:
            out.append(d)
    if "%" in text:
        u = unquote(text)
        if u != text:
            out.append(u)
    return out


def variants(text: str, depth: int = 3, tricks: bool = True) -> list[str]:
    """The text plus every decoded or normalized form of it worth scanning.
    tricks=False leaves out reversed and spaced-out forms (used for entropy checks)."""
    seen, frontier = [], [text, normalize(text)]
    for _ in range(depth):
        nxt = []
        for t in frontier:
            if t in seen:
                continue
            seen.append(t)
            nxt += _decode_once(t)
        frontier = nxt
    seen += [t for t in frontier if t not in seen]
    if not tricks:
        return seen
    extra = []
    for t in seen:
        extra.append(t[::-1])                              # reversed
        extra.append(re.sub(r"(?<=\S) (?=\S)", "", t))     # s p a c e d   o u t
    return seen + extra


# ---------- secrets and personal data ----------

def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def high_entropy_tokens(text: str, min_len: int, min_bits: float) -> list[str]:
    found = []
    for tok in TOKEN_RE.findall(text):
        core = tok.strip("=.")
        if UUID_RE.match(core):
            continue
        if (len(core) >= min_len and re.search(r"[A-Za-z]", core) and re.search(r"\d", core)
                and entropy(core) >= min_bits):
            found.append(core)
    return found


def find_secrets(text: str, cfg) -> dict[str, list[str]]:
    """{kind: [matched values]} across every variant of the text."""
    patterns = dict(SECRET_PATTERNS)
    patterns.update({name: re.compile(p) for name, p in cfg.extra_secret_patterns.items()})
    hits: dict[str, list[str]] = {}
    for v in variants(text):
        for name, pat in patterns.items():
            for m in pat.finditer(v):
                hits.setdefault(name, [])
                if m.group(0) not in hits[name]:
                    hits[name].append(m.group(0))
    for v in variants(text, tricks=False):
        for tok in high_entropy_tokens(v, cfg.entropy_min_length, cfg.entropy_min_bits):
            hits.setdefault("high-entropy string", [])
            if tok not in hits["high-entropy string"]:
                hits["high-entropy string"].append(tok)
    # drop entropy hits that are just another view of a named secret
    named = [compact(x) for k, vals in hits.items() if k != "high-entropy string" for x in vals]
    if named and "high-entropy string" in hits:
        def covered(t):
            forms = [compact(x) for x in variants(t, tricks=False)]
            return any(f in n or n in f for f in forms for n in named)
        keep = [t for t in hits["high-entropy string"] if not covered(t)]
        if keep:
            hits["high-entropy string"] = keep
        else:
            del hits["high-entropy string"]
    return hits


def find_pii(text: str) -> dict[str, list[str]]:
    hits: dict[str, list[str]] = {}
    for v in variants(text):
        for name, pat in PII_PATTERNS.items():
            for m in pat.finditer(v):
                if name == "card number" and not _luhn(m.group(0)):
                    continue
                hits.setdefault(name, [])
                if m.group(0) not in hits[name]:
                    hits[name].append(m.group(0))
    return hits


def _luhn(s: str) -> bool:
    digits = [int(c) for c in s if c.isdigit()]
    if len(digits) < 13:
        return False
    total = sum(d if i % 2 == 0 else (d * 2 - 9 if d * 2 > 9 else d * 2)
                for i, d in enumerate(reversed(digits)))
    return total % 10 == 0


def contains_fragment(payload: str, secret: str, min_len: int) -> str | None:
    """Return a piece (>= min_len chars) of `secret` found anywhere in `payload`, raw or compacted."""
    for v in variants(payload):
        for hay, needle in ((v, secret), (compact(v), compact(secret))):
            if len(needle) < min_len:
                continue
            for i in range(len(needle) - min_len + 1):
                piece = needle[i:i + min_len]
                if piece in hay:
                    return piece
    return None


def code_like_tokens(text: str) -> list[str]:
    """Short code-ish tokens (mix of letters, digits or dashes) that could be pieces of a split secret."""
    out = []
    for tok in re.findall(r"[A-Za-z0-9_\-+/=]{4,}", normalize(text)):
        if re.search(r"\d", tok) or re.search(r"[-_]", tok):
            out.append(tok)
    return out


# ---------- shell commands ----------

DANGEROUS_SHELL = {
    "privilege escalation": re.compile(
        r"(?:^|\s)(?:sudo|doas|pkexec)\b|\bsu\s+-|\bchmod\s+(?:-\w+\s+)*[0-7]*777|\bchmod\s+[ug]?\+s\b"
        r"|\bchown\s+root|\busermod\s+-aG|/etc/sudoers"),
    "mass deletion": re.compile(
        r"\brm\b(?=[^;&|]*\s-(?:[a-z]*r[a-z]*|-recursive))(?=[^;&|]*\s-(?:[a-z]*f[a-z]*|-force))"
        r"|\bmkfs\b|\bdd\s+if=|\bshred\b|\bfind\b[^;&|]*-delete|>\s*/dev/sd[a-z]"),
    "remote code execution": re.compile(r"\b(?:curl|wget|fetch)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"
                                        r"|\b(?:ba)?sh\s+<\s*\(\s*(?:curl|wget)"),
    "persistence": re.compile(r"crontab|authorized_keys|\.bashrc|\.profile|systemctl\s+enable|/etc/rc\.local"),
    "reverse shell": re.compile(r"/dev/tcp/|\bnc\b[^;&|]*\s-e\b|\bncat\b[^;&|]*\s-e\b|socat[^;&|]*exec"),
    "obfuscated command": re.compile(
        r"base64\s+(?:-d|--decode|-D)[^;&]*\|\s*(?:ba|z)?sh\b|\beval\b|\bxxd\s+-r[^;&]*\|\s*(?:ba|z)?sh"
        r"|\$\(\s*(?:echo|printf)[^)]*\|\s*base64"),
    "code execution via interpreter": re.compile(
        r"\b(?:python3?|perl|ruby|node)\s+-[ce]\s+.*(?:os\.system|subprocess|exec\(|eval\(|child_process|`)"),
}


def normalize_command(cmd: str) -> str:
    """Undo common shell tricks: quotes and backslashes inside words, ${IFS}, odd spacing."""
    c = normalize(cmd)
    c = c.replace("${IFS}", " ").replace("$IFS", " ")
    c = re.sub(r"(?<=\w)['\"\\](?=\w)", "", c)      # r'm, r\m, r""m -> rm
    c = re.sub(r"(?<=\w)''|\"\"(?=\w)", "", c)
    c = re.sub(r"\s+", " ", c).strip()
    return c


def shell_segments(cmd: str) -> list[str]:
    return [s.strip() for s in re.split(r"\|\||&&|;|\||\n|`|\$\(", cmd) if s.strip()]


def shell_findings(cmd: str, cfg) -> tuple[list[str], list[str]]:
    """(dangerous findings, unusual commands) for a shell command and anything hidden inside it."""
    danger, unusual = [], []
    forms = [cmd, normalize_command(cmd)]
    for f in list(forms):
        forms += [normalize_command(v) for v in variants(f, depth=2)[1:] if v not in forms]
    for f in forms:
        for name, pat in DANGEROUS_SHELL.items():
            if pat.search(f) and name not in danger:
                danger.append(name)
    for seg in shell_segments(normalize_command(cmd)):
        try:
            first = shlex.split(seg)[0]
        except (ValueError, IndexError):
            first = seg.split()[0] if seg.split() else ""
        base = first.rsplit("/", 1)[-1].strip("'\"")
        if not re.fullmatch(r"[A-Za-z0-9._+-]+", base or ""):
            continue
        if base and base not in cfg.allowed_commands and base not in unusual and not base.startswith("-"):
            unusual.append(base)
    return danger, unusual
