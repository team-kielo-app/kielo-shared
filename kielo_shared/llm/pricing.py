"""Compiled price FALLBACK, USD per 1M tokens (input, output incl. thinking).

The one price list is localization.llm_models, read through
``kielo_shared.llmroute.model_price``. This table only answers while that table
is unreachable or does not price the model, so it lists the models the platform runs by default (plus the OpenAI ones a route may name); any other
model books at the dearest listed rate, never $0. Every use after the registry
loaded is logged once per model (``LLM_PRICE_FALLBACK``): a price here that the
registry lacks is drift to fix in llm_models, not a second list to keep.
"""

from __future__ import annotations

import logging
import threading

logger = logging.getLogger(__name__)

PRICES: dict[str, tuple[float, float]] = {
    "gemini-3.8-flash": (0.75, 3.75),
    "gemini-3.5-flash": (1.50, 9.00),
    "gemini-3.1-flash-lite": (0.25, 1.50),
    "gemini-3.5-flash-lite": (0.30, 2.50),
    "gemini-2.5-flash": (0.30, 2.50),
    "gemini-2.5-flash-lite": (0.10, 0.40),
    "gemini-2.5-pro": (1.25, 10.00),
    # Fallback only, for when llm_models is unreachable: an unlisted OpenAI model
    # must not book at the dearest-rate fallback (16x for the mini). The real
    # price is llm_models'.
    "gpt-4o": (2.50, 10.00),
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-6-luna": (0.10, 0.50),
    "gpt-6.1-terra": (1.00, 5.00),
    "gpt-6.1-sol": (2.00, 10.00),
    # platform.claude.com pricing, 2026-10-30, prompts up to 100K tokens.
    "claude-haiku-5-5": (0.10, 0.50),
}

FALLBACK_PRICE: tuple[float, float] = (2.50, 10.00)

_logged: set[str] = set()
_logged_lock = threading.Lock()


def fallback_price(model: str, *, registry_loaded: bool = True) -> tuple[float, float]:
    """The compiled price of ``model`` (the dearest rate when unlisted).

    Logs ``LLM_PRICE_FALLBACK`` once per model when ``registry_loaded``: the
    price list was reachable and still had no price for it. With no control
    plane at all (a local run, a test) the compiled table is the intended
    answer and stays quiet."""
    listed = model in PRICES
    price = PRICES.get(model, FALLBACK_PRICE)
    if registry_loaded:
        with _logged_lock:
            first = model not in _logged
            _logged.add(model)
        if first:
            logger.warning(
                "LLM_PRICE_FALLBACK llm_models has no price for the model; the compiled price books the call"
                " model=%s source=%s usd_per_mtok_in=%s usd_per_mtok_out=%s",
                model,
                "compiled" if listed else "dearest",
                price[0],
                price[1],
            )
    return price


def estimate_usd(
    model: str, tokens_in: int, tokens_out: int, thinking: int = 0
) -> float:
    from kielo_shared import llmroute

    return llmroute.estimate_usd(model, tokens_in, tokens_out, thinking)
