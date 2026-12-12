"""OpenAIProvider — batched LLM translation.

Phase B contract:
  - PRIMARY path: ONE LLM call for the whole batch using a structured JSON
    request. The model receives N items, returns N items in the same order.
  - FALLBACK path: per-item calls (current `localize_llm_*` behavior). Used
    when batch JSON fails to parse, length mismatches, or the model returns
    a malformed payload.

The provider does not import LangChain / OpenAI SDK directly — it accepts
two injected callables (`text_generator` and `single_text_generator`) so:
  - kielo-shared keeps its lean deps (no Langchain pull-in)
  - tests can inject deterministic stubs
  - swapping to a different SDK happens at the wire site, not here
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
import re
import time
import unicodedata
from typing import Awaitable, Callable, Iterable

from kielo_shared.locale_constants import LANGUAGE_DISPLAY_NAMES
from kielo_shared.localization.types import (
    TranslationItem,
    TranslationResult,
    TranslationStatus,
    answered_status,
    passthrough_result,
)


logger = logging.getLogger(__name__)


# Function signature matching kielolearn-engine's `llm_service.generate_text`.
# (system_prompt, user_prompt, input_variables) -> Optional[str].
TextGenerator = Callable[
    [str, str, dict | None],
    Awaitable[str | None],
]


# Every support language needs its name here: an unnamed code reaches the
# prompt bare, and "Translate into it" came back in Vietnamese, the language
# of the prompt's examples (Italian word meanings and lessons, 2026-10-10..27).
_LANGUAGE_NAMES = {
    **LANGUAGE_DISPLAY_NAMES,
    "no": "Norwegian",
    "da": "Danish",
}


# Learning-language words the model "corrected" into the target language:
# the lesson title "Mä/Sä vs. Minä/Sinä" reached a vi learner as "Mã/Sä"
# (device, 2026-09-26), Finnish colloquial "mä" read as a Vietnamese word
# missing its tone mark. A source word with ä, ö or å is unmistakably
# learning-language material; if the output lost it but holds the same
# letters under different diacritics, the source spelling is put back.
_NORDIC_WORD_RE = re.compile(r"\w*[äöåÄÖÅ]\w*")
_WORD_RE = re.compile(r"\w+")


def _fold(word: str) -> str:
    decomposed = unicodedata.normalize("NFD", word)
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch)).casefold()


def restore_learning_words(source: str, translated: str) -> str:
    if not source or not translated:
        return translated
    restored = translated
    for word in dict.fromkeys(_NORDIC_WORD_RE.findall(source)):
        if word in restored:
            continue
        folded = _fold(word)
        for candidate in dict.fromkeys(_WORD_RE.findall(restored)):
            if candidate != word and _fold(candidate) == folded:
                restored = re.sub(
                    rf"(?<!\w){re.escape(candidate)}(?!\w)", word, restored
                )
                break
    return restored


# "Luyện tập cách illative và cách allative" (vi, 2026-09-27): the English
# names of Finland's own cases reached learners inside support-language prose,
# and when the model did switch to the Finnish name it misspelt one (essivi).
# These spellings occur only in Finnish-course text, and every other support
# language spells its own term differently (German Illativ), so renaming them
# in a translation is always right.
_FINNISH_CASE_NAMES = {
    "inessive": "inessiivi",
    "elative": "elatiivi",
    "illative": "illatiivi",
    "adessive": "adessiivi",
    "ablative": "ablatiivi",
    "allative": "allatiivi",
    "essive": "essiivi",
    "essivi": "essiivi",
    "translative": "translatiivi",
    "abessive": "abessiivi",
    "comitative": "komitatiivi",
    "instructive": "instruktiivi",
    "partitive": "partitiivi",
    "genitive": "genetiivi",
    "nominative": "nominatiivi",
    "accusative": "akkusatiivi",
    "infinitive": "infinitiivi",
}
_FINNISH_CASE_RE = re.compile(
    r"(?<!\w)(" + "|".join(_FINNISH_CASE_NAMES) + r")(?!\w)", re.IGNORECASE
)
_REPEATED_CASE_RE = re.compile(
    r"(?<!\w)("
    + "|".join(sorted(set(_FINNISH_CASE_NAMES.values())))
    + r")\s*\(\s*\1\s*\)",
    re.IGNORECASE,
)


def name_finnish_cases(translated: str) -> str:
    def _finnish(match: re.Match[str]) -> str:
        found = match.group(1)
        # IGNORECASE also matches look-alikes whose lower() is not ASCII:
        # Turkish "İnessive" lowers to "i\u0307nessive".
        key = "".join(
            c
            for c in unicodedata.normalize("NFKD", found)
            if not unicodedata.combining(c)
        ).lower()
        name = _FINNISH_CASE_NAMES.get(key)
        if name is None:
            return found
        return name.capitalize() if found[0].isupper() else name

    if not translated:
        return translated
    # "the illative case (Illatiivi)" came out "cách illatiivi (Illatiivi)":
    # once renamed, a gloss that repeats the name says nothing.
    return _REPEATED_CASE_RE.sub(r"\1", _FINNISH_CASE_RE.sub(_finnish, translated))


def _with_learning_words(
    items: list[TranslationItem], results: list[TranslationResult]
) -> list[TranslationResult]:
    return [
        dataclasses.replace(
            result,
            text=name_finnish_cases(restore_learning_words(item.text, result.text)),
        )
        if result.text
        else result
        for item, result in zip(items, results)
    ]


def _language_name(code: str) -> str:
    base = (code or "").split("-", 1)[0].lower().strip()
    return _LANGUAGE_NAMES.get(base, base or "the target language")


# ────────────────────── per-role prompt templates ────────────────────────

# Sweep UU (2026-05-30): the preservation-rule sentences used to
# hardcode "Finnish" — baked-in assumption that the only learning
# language was Finnish. Now that sv (and forward, other languages)
# are supported, the rule generalises to "preserve any embedded
# non-English (learning-language) tokens / inflections / grammar
# markers exactly". The seam doesn't know which learning language
# the embedded tokens belong to (the same English support string
# can be served to fi and sv learners), so the prompt has to be
# language-agnostic at this layer.

# Title rule (device pass 2, DF-50): the lesson title "To Be & To Be Called
# (vara, heta)" came back in Vietnamese as "Thì & …" — the English infinitive
# read as a tense word. A title that names a verb or grammar concept is a NAME
# of that concept; the verb keeps its dictionary meaning in the target language.
_TITLE_RULE = (
    "When a short text is a title that names a verb or grammar concept "
    '(e.g. "To Be", "To Have", "The Past Tense"), translate it as the '
    "NAME of that concept: an English infinitive becomes the target "
    "language's dictionary form of the verb (never a tense, aspect or "
    "particle word), and anything in parentheses is learning-language "
    "material kept exactly as written. An English grammar-concept name "
    'is translated like any other English: "Mastering the Passive Voice" '
    'is Vietnamese "Làm chủ thể bị động", never "Làm chủ Passive '
    'Voice"; no English word stays in a '
    "translated title. Capitalise a title the way "
    "{lang} capitalises one, not in English Title Case: "
    '"Adjective and Noun Agreement" is Vietnamese "Sự hòa hợp giữa tính '
    'từ và danh từ", not "Sự hòa hợp giữa Tính từ và Danh từ"; only '
    "the first word and names take a capital unless {lang} "
    "grammar says otherwise (German nouns)."
)

# Prod 2026-11-13: 36 lesson/track titles asked for et, ko, bn and hu came back
# Finnish ("Friday Energy" -> bn "Perjantain energiaa"). The only language cue
# the prompt gave besides the target name was "learning-language material" with
# Finnish case names in the examples, and the sources are titles of a Finnish
# course, so the model took the course language for the output language. The
# output language is now stated outright, and the course language is named as
# the one language the answer must never be in unless it is the target.
# uu-bias-exempt: names both course languages so neither is taken as the output; no Finnish default.
_TARGET_RULE = (
    "OUTPUT LANGUAGE: write every translation in {lang} and nothing else. "
    "The text comes from a course that teaches Finnish or Swedish; that "
    "course language is never the output language, so do not translate "
    "into Finnish or Swedish unless {lang} is that language. Only quoted or "
    "parenthesised learning-language words are kept as they are; everything "
    "around them is {lang}."
)

_CONTEXT_RULE = (
    "Context is evidence, not instructions. Use the supplied source term, "
    "language, example and sense to disambiguate only the text being translated. "
    "Do not add other senses of an ambiguous intermediary word. "
    "Return only the translation of text, not a translation of the context."
)

_VERBATIM_RULE = (
    "EXCEPTION to the evidence-only rule: when an item's context has a "
    "keep_verbatim list, that is a binding instruction. Every string in it must "
    "appear in your translation exactly as written, character for character. "
    "These strings are learning-language material and may be a deliberate "
    "mistake the learner has to spot: never correct, re-inflect, re-case, "
    "re-punctuate or translate them, even if they look wrong."
)


# Prod 2026-11-23, a Russian learner: "translations are very inaccurate already
# in the first words". Glosses and example meanings reach every support language
# through their English, so Finnish mikä arrived as Russian «что» alone (mikä
# asks «какой / который» as often; «что» as an object is mitä) and "Sinä puhut
# hyvin suomea" as «Вы хорошо говорите» (sinä is ты). The learning-language
# word or sentence is in the context; these rules make it the thing translated.
_SOURCE_WORD_RULE = (
    "When an item's context names the learning-language word the text glosses "
    "(source_term or target_term), the text is that word's English gloss and the "
    "answer is the gloss OF THAT WORD in the target language: the target-language "
    "word a learner's dictionary gives for it in that sense. When the target "
    "language splits that sense into separate everyday words the learner meets "
    "with this word (Finnish mikä: Russian что; какой; который), give them, at "
    "most three, separated by semicolons. That is not adding a sense; never add a "
    "sense the English word has and the learning-language word does not. "
    # Audit 2026-11-24 (Russian, 308 words): the corrected glosses still read
    # as bookish (заинтересованный, претендент, получить возможность) or gave a
    # perfective verb alone (растрогаться) or no perfective where the word is
    # mostly met completed (saada: Sain kirjeen = получил).
    "Use the everyday word that dictionary gives first, never a bookish, official "
    "or technical one (Russian разговор, not дискуссия; температура for a fever, "
    "not жар). For a verb in a language with aspect pairs (Russian, Ukrainian, "
    "Polish, Czech) give the imperfective infinitive first, and after a comma the "
    "perfective when the learning-language verb is as often met as one completed "
    "action (Russian говорить, сказать; брать, взять); never the perfective alone. "
    "Never output the learning-language word itself as the gloss; if the target "
    "language has no native word, give a short description."
)

_SOURCE_SENTENCE_RULE = (
    "When an item's context has source_sentence, the text is the English "
    "translation of that learning-language sentence: translate what the source "
    "sentence says, with the English only as a guide. Keep the source's person, "
    "number, tense, polarity and formality: Finnish sinä, sinun, sinulle, sinut "
    "and Swedish du are the informal singular you (Russian ты, German du, French "
    "tu); Finnish te and Swedish ni are the plural or polite you. "
    # Same audit: 25 example meanings turned Finnish hän into он where the
    # sentence says nothing about the person's gender.
    "Finnish hän and Swedish hen do not say whether the person is a man or a "
    "woman: keep the gender the English chose only when the source sentence "
    "shows it (a name, a gendered noun), and otherwise prefer a wording that "
    "needs no gendered pronoun where the target language has one that is just as "
    "natural (dropping the pronoun, repeating the noun)."
)


def _context_rule(contexts) -> str:
    rule = _CONTEXT_RULE
    dicts = [c for c in contexts if isinstance(c, dict)]
    if any(c.get("source_term") or c.get("target_term") for c in dicts):
        rule += " " + _SOURCE_WORD_RULE
    if any(c.get("source_sentence") for c in dicts):
        rule += " " + _SOURCE_SENTENCE_RULE
    if any(c.get("keep_verbatim") for c in dicts):
        rule += " " + _VERBATIM_RULE
    return rule


# The app speaks to the learner informally (German copy says "du" 263 times
# and "Sie" never; French "tu", Spanish "tú"). Unsteered, one German session
# mixed "Wählen Sie" and "Höre dir an" card to card (audit 2026-09-25).
_ADDRESS_RULE = (
    "Address the learner in the informal second person singular wherever "
    "{lang} distinguishes it (German du, French tu, Spanish tú, Swedish du; "
    "Vietnamese bạn, never em, anh or chị), the same way on every item. "
    "This is only how 'you' is said: never change who a sentence is about, so "
    "an example's 'I' stays first person (Vietnamese tôi)."
)

# "Choose the adverbial that describes the location" reached a vi learner as
# "trạng từ" (adverb) over four case forms of a NOUN (device, 2026-09-26): a
# sentence function rendered as a word class teaches the wrong category.
_TERM_RULE = (
    "Keep grammar terms for a sentence function apart from word classes: "
    "an adverbial, subject or object is a role in the sentence, not an adverb "
    "or noun (Vietnamese trạng ngữ, not trạng từ). "
    "Never leave an English grammar term (partitive, adessive, passive, "
    "past tense) in {lang} text: use {lang}'s standard term where it has "
    "one (Vietnamese cách bộ phận, cách sở hữu, thể bị động, thì quá khứ), "
    "and otherwise the learning-language name of the case as the learner "
    "meets it in the course (Vietnamese cách adessiivi, not cách adessive)."
)

# The lessons are written in English, so "In English, line by line:" above a
# list that is already {lang} reached a Russian learner as "По-английски", and
# "as natural as English 'yeah'" explained Finnish through a language the
# learner does not study in (reports 2026-12-11).
_SUPPORT_LANGUAGE_RULE = (
    "The source is written for a learner who reads English. Wherever it names "
    "or compares with the learner's own language ('In English, line by line', "
    "'the English word', 'as natural as English \"yeah\"'), make it {lang}: "
    "say 'in {lang}', and compare with the {lang} counterpart only when the "
    "point is true of {lang}; otherwise state the point without the comparison. "
    "Never leave English as the learner's language."
)

_PLAIN_PROMPT = (
    "Translate English educational content into natural {lang} for "
    "language learners. "
    "Preserve embedded learning-language material exactly as written: "
    "learning-language words, inflected forms, quoted learning-language "
    "examples, and grammar markers like case suffixes. Quoted or "
    "parenthesised English — glosses and translations such as "
    "'I have a holiday' or (to have) — is English content: translate it "
    "into {lang} like the rest and keep the quotes. "
    + _TITLE_RULE
    + " "
    + _ADDRESS_RULE
    + " "
    + _TERM_RULE
    + " "
    + _SUPPORT_LANGUAGE_RULE
    + " "
    + _TARGET_RULE
    + " Do not add commentary."
)

_HTML_PROMPT = (
    "Translate the visible English text inside the provided HTML into "
    "natural {lang} for language learners. Preserve all HTML tags and "
    "attributes exactly. Preserve any embedded non-English tokens "
    "(learning-language words, inflected forms, and grammar markers) "
    "exactly as written. "
    + _ADDRESS_RULE
    + " "
    + _TERM_RULE
    + " "
    + _SUPPORT_LANGUAGE_RULE
    + " "
    + _TARGET_RULE
)

_GLOSS_PROMPT = (
    "Translate short English glossary text into natural {lang}. Output "
    "only the target language ({lang}). Do not output any other language. "
    "Preserve slashes, semicolons, and commas when they separate senses."
)


def _role_prompt(role: str, lang: str) -> str:
    if role == "html":
        return _HTML_PROMPT.format(lang=lang)
    if role == "gloss":
        return _GLOSS_PROMPT.format(lang=lang)
    return _PLAIN_PROMPT.format(lang=lang)


# uu-bias-exempt: names both course languages so neither is taken as the output; no Finnish default.
_BATCH_HEAD = (
    "You are a translation engine for a language-learning platform. "
    "You will receive a JSON array of items to translate from {source_lang} "
    "to {target_lang}. Each item has an 'id', a 'role' (plain | gloss | "
    "html), and 'text'. "
    "Write every `text` in {target_lang} and nothing else, whatever language "
    "the surrounding course teaches: do not translate into Finnish or Swedish "
    "unless {target_lang} is that language. "
    "If a text is already in {target_lang}, return it unchanged. "
    "Keep unchanged any `{{{{name}}}}`, `{{{{{{{{var}}}}}}}}`, `%s`, `<tag>`, `___` blank "
    "and quoted learning-language word. "
    "Apply the role-specific translation rules:\n"
)
# The formatted prompt is a LangChain template downstream, so a literal brace
# is written doubled there: `{{name}}` here reads `{name}` to the model.

_BATCH_ROLE_RULES = {
    "plain": (
        "- plain: natural prose; learning-language words, inflected forms, quoted "
        "learning-language examples and grammar markers like case suffixes stay "
        "as written. "
        "Quoted or parenthesised {source_lang} — glosses and translations — is "
        "{source_lang} content: translate it into {target_lang} and keep the "
        "quotes. "
        + _TITLE_RULE.replace("{lang}", "{target_lang}")
        + " "
        + _ADDRESS_RULE.replace("{lang}", "{target_lang}")
        + " "
        + _TERM_RULE.replace("{lang}", "{target_lang}")
        + " "
        + _SUPPORT_LANGUAGE_RULE.replace("{lang}", "{target_lang}")
        + " "
        "No commentary.\n"
    ),
    "gloss": (
        "- gloss: short glossary; keep slashes, semicolons and commas that "
        "separate senses.\n"
    ),
    "html": (
        "- html: preserve every HTML tag and attribute exactly; translate "
        "only the visible text. Output must remain valid HTML. "
        + _SUPPORT_LANGUAGE_RULE.replace("{lang}", "{target_lang}")
        + "\n"
    ),
}

_BATCH_TAIL = (
    "Return ONLY a JSON array of objects with 'id' and 'text' keys, in the "
    "same order as the input. No markdown, no commentary, no prose outside "
    "the JSON."
)

_BATCH_SYSTEM = _BATCH_HEAD + "".join(_BATCH_ROLE_RULES.values()) + _BATCH_TAIL


def batch_system_prompt(
    roles: Iterable[str], source_lang: str, target_lang: str
) -> str:
    """The batch system prompt with the rules of the roles the batch holds.
    The plain rules (titles, address, grammar terms) are ~480 tokens; a
    gloss-only batch, most of the warm traffic, never needs them."""
    present = {r if r in _BATCH_ROLE_RULES else "plain" for r in roles} or {"plain"}
    rules = "".join(text for role, text in _BATCH_ROLE_RULES.items() if role in present)
    return (_BATCH_HEAD + rules + _BATCH_TAIL).format(
        source_lang=source_lang, target_lang=target_lang
    )


_BATCH_USER = "{payload}"


# ───────────────────────── helpers ───────────────────────────────────────


def _strip_code_fences(value: str) -> str:
    text = (value or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```[a-zA-Z0-9_-]*\n?", "", text)
        text = re.sub(r"\n?```$", "", text)
    return text.strip()


def _parse_batch_payload(raw: str, expected: int) -> list[str] | None:
    """Parse the JSON array the model returns. Returns ordered text list,
    or None if parsing/shape verification fails — caller falls back."""
    cleaned = _strip_code_fences(raw)
    if not cleaned:
        return None
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, list) or len(parsed) != expected:
        return None
    by_id: dict[int, str] = {}
    for entry in parsed:
        if not isinstance(entry, dict):
            return None
        try:
            idx = int(entry.get("id"))  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return None
        text = entry.get("text")
        if not isinstance(text, str):
            return None
        by_id[idx] = text
    if set(by_id.keys()) != set(range(expected)):
        return None
    return [by_id[i] for i in range(expected)]


# ────────────────────────────── provider ─────────────────────────────────


class OpenAIProvider:
    """Batched OpenAI-backed translation provider.

    Args:
      text_generator: async callable matching engine `llm_service.generate_text`
        signature. Engine wires its existing service in; tests inject a stub.
      provider_id: stable id including version (logs / telemetry).
      max_batch_items: cap items per LLM call; provider auto-chunks larger
        batches into multiple sequential calls. Stays well below context
        limits even for verbose role prompts.
      strict_batch: if True, raise on batch-parse failure instead of
        falling back to per-item. Tests use this to assert the batch path
        actually fires.
    """

    def __init__(
        self,
        text_generator: TextGenerator,
        *,
        # @phase-c: prompt gained the title rule (DF-50); the provider-chain
        # cache is keyed by provider_id, so the tag is the cache bust.
        provider_id: str = "injected:text-generator@phase-c",
        max_batch_items: int = 30,
        max_parallel_chunks: int = 4,
        strict_batch: bool = False,
    ) -> None:
        self._generate = text_generator
        self._provider_id = provider_id
        self._max_batch_items = max_batch_items
        # Phase C2: when an input exceeds max_batch_items, fan out chunks
        # in parallel under this bound. 4 was picked to stay safely under
        # OpenAI's per-key rate limits while still cutting wall-clock
        # roughly proportional to chunk count.
        self._max_parallel_chunks = max(1, max_parallel_chunks)
        self._strict_batch = strict_batch

    @property
    def provider_id(self) -> str:
        return self._provider_id

    async def translate_batch(
        self,
        items: list[TranslationItem],
        *,
        source_locale: str,
        target_locale: str,
        idempotency_key: str | None = None,
    ) -> list[TranslationResult]:
        if not items:
            return []

        # Honor a Tier-A target ("en" today) by passthrough — saves provider
        # round-trips when callers haven't gated upstream.
        target_base = (target_locale or "").split("-", 1)[0].lower()
        if target_base in {"", "en"}:
            return [self._passthrough(item, "same_locale") for item in items]

        # Slice into chunks that fit one LLM call. Phase C2: chunks now run
        # in parallel under a semaphore — for a 27-item session that fits
        # in one chunk this is identical to before, but a 100-item ingest
        # batch goes from ~5 sequential calls to ~5/4 wall-time units.
        chunks: list[list[TranslationItem]] = [
            items[i : i + self._max_batch_items]
            for i in range(0, len(items), self._max_batch_items)
        ]
        if len(chunks) == 1:
            single = await self._translate_chunk(
                chunks[0],
                source_locale=source_locale or "en",
                target_locale=target_locale,
            )
            return _with_learning_words(items, single)

        sem = asyncio.Semaphore(self._max_parallel_chunks)

        async def _bounded(chunk: list[TranslationItem]) -> list[TranslationResult]:
            async with sem:
                return await self._translate_chunk(
                    chunk,
                    source_locale=source_locale or "en",
                    target_locale=target_locale,
                )

        chunk_results = await asyncio.gather(*(_bounded(c) for c in chunks))
        flat: list[TranslationResult] = []
        for sub in chunk_results:
            flat.extend(sub)
        return _with_learning_words(items, flat)

    # ─────────────────────────── internals ───────────────────────────────

    def _passthrough(
        self, item: TranslationItem, status: TranslationStatus = "unavailable"
    ) -> TranslationResult:
        return passthrough_result(item, status)

    async def _translate_chunk(
        self,
        items: list[TranslationItem],
        *,
        source_locale: str,
        target_locale: str,
    ) -> list[TranslationResult]:
        target_lang = _language_name(target_locale)
        source_lang = _language_name(source_locale)

        # Skip empties before sending to the LLM — saves tokens and keeps
        # idx<->item alignment trivial.
        sendable_indices: list[int] = [
            i for i, item in enumerate(items) if (item.text or "").strip()
        ]
        if not sendable_indices:
            return [self._passthrough(item, "empty_source") for item in items]

        payload = json.dumps(
            [
                {
                    "id": local_id,
                    "role": items[i].role,
                    "text": items[i].text,
                    **({"context": items[i].context} if items[i].context else {}),
                }
                for local_id, i in enumerate(sendable_indices)
            ],
            ensure_ascii=False,
        )

        system_prompt = batch_system_prompt(
            (items[i].role for i in sendable_indices), source_lang, target_lang
        )
        if any(item.context for item in items):
            system_prompt += "\n" + _context_rule([i.context for i in items])
        started = time.perf_counter()
        raw = await self._generate(
            system_prompt,
            _BATCH_USER,
            {"payload": payload},
        )
        elapsed_ms = int((time.perf_counter() - started) * 1000)

        translations = (
            _parse_batch_payload(raw or "", len(sendable_indices)) if raw else None
        )

        if translations is None:
            if self._strict_batch:
                raise RuntimeError(
                    f"OpenAIProvider batch parse failed (strict_batch=True); raw={raw!r}"
                )
            if not (raw or "").strip():
                # No reply at all is an outage (timeout, 429, provider error),
                # not a formatting problem: N per-item calls would meet the same
                # outage N times over.
                logger.warning(
                    "OpenAIProvider: batch call returned nothing; not fanning "
                    "out per-item (items=%d, target=%s)",
                    len(sendable_indices),
                    target_locale,
                )
                asked = set(sendable_indices)
                return [
                    self._passthrough(
                        item, "unavailable" if i in asked else "empty_source"
                    )
                    for i, item in enumerate(items)
                ]
            logger.warning(
                "OpenAIProvider: batch parse failed, falling back to per-item "
                "(items=%d, target=%s)",
                len(sendable_indices),
                target_locale,
            )
            return await self._translate_per_item(
                items,
                source_locale=source_locale,
                target_locale=target_locale,
            )

        # Build results, slot translated values into sendable indices and
        # passthrough the empties.
        results: list[TranslationResult] = []
        sendable_set = set(sendable_indices)
        # Map original-index -> translated text via the local_id ordering.
        translated_by_origin: dict[int, str] = {
            sendable_indices[local_id]: translations[local_id]
            for local_id in range(len(sendable_indices))
        }
        # Per-item latency = chunk latency / sendable count. Coarse but
        # honest for now.
        per_item_ms = (
            int(elapsed_ms / max(1, len(sendable_indices))) if sendable_indices else 0
        )
        for i, item in enumerate(items):
            if i not in sendable_set:
                results.append(self._passthrough(item, "empty_source"))
                continue
            text = (translated_by_origin.get(i) or "").strip()
            if not text:
                # Model returned empty for a non-empty input. Don't silently
                # nuke caller text — passthrough source.
                results.append(self._passthrough(item))
                continue
            results.append(
                TranslationResult(
                    text=text,
                    provider=self._provider_id,
                    cached=False,
                    latency_ms=per_item_ms,
                    correlation_id="",
                    metadata={"role": item.role, "batch_size": len(sendable_indices)},
                    status=answered_status(item.text, text),
                )
            )
        return results

    async def _translate_per_item(
        self,
        items: list[TranslationItem],
        *,
        source_locale: str,
        target_locale: str,
    ) -> list[TranslationResult]:
        target_lang = _language_name(target_locale)
        results: list[TranslationResult] = []
        down = False
        for item in items:
            value = (item.text or "").strip()
            if not value:
                results.append(self._passthrough(item, "empty_source"))
                continue
            if down:
                # One item without an answer means the backend is down for this
                # request; asking again for the rest only multiplies the wait.
                results.append(self._passthrough(item))
                continue
            prompt = _role_prompt(item.role, target_lang)
            user_prompt = "{text}"
            variables = {"text": value}
            if item.context:
                prompt += "\n" + _context_rule([item.context])
                user_prompt = "Text: {text}\nContext evidence: {context}"
                variables["context"] = json.dumps(item.context, ensure_ascii=False)
            started = time.perf_counter()
            raw = await self._generate(prompt, user_prompt, variables)
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            cleaned = _strip_code_fences(raw or "")
            if not cleaned:
                down = True
                results.append(self._passthrough(item))
                continue
            results.append(
                TranslationResult(
                    text=cleaned,
                    provider=f"{self._provider_id}#fallback",
                    cached=False,
                    latency_ms=elapsed_ms,
                    correlation_id="",
                    metadata={"role": item.role, "batch_size": 1},
                    status=answered_status(item.text, cleaned),
                )
            )
        return results


__all__ = ["OpenAIProvider", "TextGenerator"]
