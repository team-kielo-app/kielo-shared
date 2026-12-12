"""Thinking effort for a route's thinking budget, shared by every Claude and
OpenAI call site.

A route's ``thinking_budget`` is a Gemini token budget. Claude and OpenAI take an
effort level instead (a token budget is a 400 on current Claude models):
``None`` or negative keeps the model's own default, up to 1024 asks for low
effort, more for medium. OpenAI also takes 0 as no reasoning; current Claude
models cannot turn thinking off, so 0 is low effort there.
"""

from __future__ import annotations

from typing import Optional

LOW_EFFORT_MAX_BUDGET = 1024


def claude_effort(thinking_budget: Optional[int]) -> Optional[str]:
    """The Claude effort level a thinking budget asks for; None leaves the model's default."""
    if thinking_budget is None or thinking_budget < 0:
        return None
    return "low" if thinking_budget <= LOW_EFFORT_MAX_BUDGET else "medium"


def openai_effort(thinking_budget: Optional[int]) -> Optional[str]:
    """The OpenAI reasoning effort a thinking budget asks for; None leaves the model's default."""
    if thinking_budget is None or thinking_budget < 0:
        return None
    if thinking_budget == 0:
        return "none"
    return "low" if thinking_budget <= LOW_EFFORT_MAX_BUDGET else "medium"
