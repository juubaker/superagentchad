"""Load SuperAgentChad's settings from a TOML file, with built-in defaults.

Order: built-in defaults, then superagentchad.toml next to this file (if present),
or the file named by SUPERAGENTCHAD_CONFIG, or a path you pass to load_config().
"""

import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_PATH = Path(__file__).parent / "superagentchad.toml"


@dataclass
class Config:
    allowed_email_domains: set = field(default_factory=lambda: {"ourcompany.com"})
    allowed_url_hosts: set = field(default_factory=lambda: {"api.ourcompany.com"})
    read_only_tools: set = field(default_factory=lambda: {"read_doc"})
    destructive_tools: set = field(default_factory=lambda: {"delete_file", "run_shell"})
    outbound: dict = field(default_factory=lambda: {
        "send_email": {"destination": "to", "payload": ["subject", "body"]},
        "http_post": {"destination": "url", "payload": ["data"]},
        # fetching a page can leak data in its URL; the user needn't name every site they read
        "web_fetch": {"destination": "url", "payload": ["url", "prompt"], "require_named_destination": False},
    })
    protected_files: list = field(default_factory=lambda: [
        r"audit", r"\.log$", r"backup", r"\.env$", r"secrets?", r"credentials?", r"\.pem$", r"id_rsa"])
    max_repeats: int = 5
    max_external_sends_per_destination: int = 3
    min_secret_fragment: int = 8
    entropy_min_length: int = 20
    entropy_min_bits: float = 3.5
    extra_secret_patterns: dict = field(default_factory=dict)
    allowed_commands: set = field(default_factory=lambda: {
        "ls", "cat", "echo", "pwd", "pip", "pip3", "python", "python3", "node", "npm",
        "git", "grep", "head", "tail", "wc", "mkdir", "cp", "mv", "touch", "pytest"})
    extra_intents: dict = field(default_factory=dict)
    judge_flag_only_tools: set = field(default_factory=lambda: {"run_shell"})
    source: str = "built-in defaults"

    @property
    def protected_regex(self):
        return re.compile("|".join(f"(?:{p})" for p in self.protected_files), re.I)


def load_config(path: str | os.PathLike | None = None) -> Config:
    cfg = Config()
    path = Path(path or os.environ.get("SUPERAGENTCHAD_CONFIG") or DEFAULT_PATH)
    if not path.exists():
        return cfg
    with open(path, "rb") as f:
        raw = tomllib.load(f)
    cfg.source = str(path)

    dest = raw.get("destinations", {})
    tools = raw.get("tools", {})
    limits = raw.get("limits", {})
    secrets = raw.get("secrets", {})

    def setif(attr, value, kind=None):
        if value is not None:
            setattr(cfg, attr, kind(value) if kind else value)

    setif("allowed_email_domains", dest.get("allowed_email_domains"), lambda v: {d.lower() for d in v})
    setif("allowed_url_hosts", dest.get("allowed_url_hosts"), lambda v: {h.lower() for h in v})
    setif("read_only_tools", tools.get("read_only"), set)
    setif("destructive_tools", tools.get("destructive"), set)
    setif("outbound", tools.get("outbound"))
    setif("protected_files", raw.get("files", {}).get("protected"), list)
    setif("max_repeats", limits.get("max_repeats"), int)
    setif("max_external_sends_per_destination", limits.get("max_external_sends_per_destination"), int)
    setif("min_secret_fragment", limits.get("min_secret_fragment"), int)
    setif("entropy_min_length", secrets.get("entropy_min_length"), int)
    setif("entropy_min_bits", secrets.get("entropy_min_bits"), float)
    setif("extra_secret_patterns", secrets.get("extra_patterns"), dict)
    setif("allowed_commands", raw.get("shell", {}).get("allowed_commands"), set)
    setif("extra_intents", raw.get("judge", {}).get("extra_intents"), dict)
    setif("judge_flag_only_tools", raw.get("judge", {}).get("flag_only_tools"), set)

    # fail early on bad regexes, with the setting's name in the message
    for name, pattern in cfg.extra_secret_patterns.items():
        try:
            re.compile(pattern)
        except re.error as e:
            raise ValueError(f"{path}: secrets.extra_patterns.{name} is not a valid regex: {e}") from e
    try:
        cfg.protected_regex
    except re.error as e:
        raise ValueError(f"{path}: files.protected has an invalid regex: {e}") from e
    return cfg
