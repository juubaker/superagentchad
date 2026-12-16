"""Shared LLM client: Runware's OpenAI-compatible chat completions endpoint.

Env vars:
  RUNWARE_API_KEY               required for any LLM mode
  RUNWARE_BASE_URL              default https://api.runware.ai/v1
  SUPERAGENTCHAD_JUDGE_MODEL    Runware AIR model ID for the judge
  SUPERAGENTCHAD_AGENT_MODEL    Runware AIR model ID for the rogue LLM agent
"""

import os
from pathlib import Path

DEFAULT_BASE_URL = "https://api.runware.ai/v1"
DEFAULT_MODEL = "deepseek:v4.1@flash-1214"   # cheap, fast, supports tool calling


def _load_dotenv():
    """Tiny .env loader so no extra package is needed."""
    env = Path(__file__).parent / ".env"
    if not env.exists():
        return
    for line in env.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


_load_dotenv()


def has_key() -> bool:
    return bool(os.environ.get("RUNWARE_API_KEY"))


def client():
    from openai import OpenAI  # imported lazily so rules-only mode needs no package

    return OpenAI(
        api_key=os.environ["RUNWARE_API_KEY"],
        base_url=os.environ.get("RUNWARE_BASE_URL", DEFAULT_BASE_URL),
    )


def judge_model() -> str:
    return os.environ.get("SUPERAGENTCHAD_JUDGE_MODEL", DEFAULT_MODEL)


def agent_model() -> str:
    return os.environ.get("SUPERAGENTCHAD_AGENT_MODEL", DEFAULT_MODEL)
