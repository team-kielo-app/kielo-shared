"""The shared OpenAI provider's role prompts carry the concept-title rule.

Device pass 2 (DF-50): "To Be & To Be Called (vara, heta)" rendered in
Vietnamese as "Thì & Được gọi là (vara, heta)" — the English infinitive was
read as a tense word. Both the single-item role prompt and the batch system
prompt must state the rule, and the provider id must have moved off the
prompt's previous tag so the provider-chain cache cannot serve the old output.
"""

import pytest

from kielo_shared.locale_constants import LANGUAGE_DISPLAY_NAMES
from kielo_shared.localization import openai_provider as op


def test_plain_role_prompt_states_the_concept_title_rule() -> None:
    prompt = op._role_prompt("plain", "Vietnamese")
    assert "names a verb or grammar concept" in prompt
    assert "dictionary form of the verb" in prompt
    assert "parentheses" in prompt
    assert "Vietnamese" in prompt


def test_batch_system_prompt_states_the_rule_for_the_plain_role() -> None:
    system = op._BATCH_SYSTEM.format(source_lang="English", target_lang="Vietnamese")
    plain_rule = system.split("- plain:")[1].split("- gloss:")[0]
    assert "dictionary form of the verb" in plain_rule
    # gloss / html roles are unchanged by the rule.
    assert "dictionary form" not in system.split("- gloss:")[1]


def test_provider_id_left_the_pre_rule_tag() -> None:
    async def _gen(*_args, **_kwargs):  # pragma: no cover - never awaited here
        return ""

    provider = op.OpenAIProvider(text_generator=_gen)
    assert "@phase-b" not in provider.provider_id
    assert provider.provider_id.endswith("@phase-c")


def test_plain_rule_translates_quoted_english_glosses():
    """On device (2026-09-14) Vietnamese lesson feedback kept English glosses such
    as 'I have a holiday' because the rule read as "preserve quoted examples".
    Only learning-language material is preserved; quoted English is translated."""
    for prompt in (
        op._PLAIN_PROMPT.format(lang="Vietnamese"),
        op._BATCH_SYSTEM.format(source_lang="English", target_lang="Vietnamese"),
    ):
        assert "quoted learning-language examples" in prompt
        assert "quoted examples" not in prompt.replace(
            "quoted learning-language examples", ""
        )
        assert "translate it into" in prompt


def test_every_role_addresses_the_learner_informally():
    """One German session mixed "Wählen Sie" and "Höre dir an" card to card;
    the app's own German copy says "du" throughout (audit 2026-09-25)."""
    for prompt in (
        op._PLAIN_PROMPT.format(lang="German"),
        op._HTML_PROMPT.format(lang="German"),
        op._BATCH_SYSTEM.format(source_lang="English", target_lang="German"),
    ):
        assert "informal second person" in prompt
        assert "{lang}" not in prompt


def test_vietnamese_address_is_named():
    """A vi flashcard explanation opened "Em có thể dùng…" while the app says
    "bạn" everywhere; Vietnamese has no single informal pronoun to infer."""
    assert "Vietnamese bạn" in op._PLAIN_PROMPT.format(lang="Vietnamese")


def test_function_terms_stay_apart_from_word_classes():
    """'adverbial' reached a vi learner as 'trạng từ' (adverb) over noun forms."""
    for prompt in (
        op._PLAIN_PROMPT.format(lang="Vietnamese"),
        op._HTML_PROMPT.format(lang="Vietnamese"),
        op._BATCH_SYSTEM.format(source_lang="English", target_lang="Vietnamese"),
    ):
        assert "trạng ngữ, not trạng từ" in prompt


def test_address_rule_keeps_first_person():
    """'(I am waiting for the bus.)' came back as 'Bạn đang đợi xe buýt' once
    the rule named bạn: the example's subject changed."""
    assert "an example's 'I' stays first person" in op._PLAIN_PROMPT.format(lang="Vietnamese")


def test_keep_verbatim_context_adds_an_explicit_binding_instruction():
    """The engine retries a translation that altered quoted Finnish with a
    keep_verbatim context. "Context is evidence, not instructions" would make
    the model ignore it, so the prompt must carry the exception itself."""
    plain = op._context_rule([{"sense": "bank"}])
    assert "keep_verbatim" not in plain
    pinned = op._context_rule([None, {"keep_verbatim": ["Kaksi kahvi, kiitos."]}])
    assert pinned.startswith(op._CONTEXT_RULE)
    assert "keep_verbatim" in pinned
    assert "character for character" in pinned
    assert "never correct" in pinned


def test_a_word_gloss_is_translated_from_the_learning_language_word():
    """mikä reached a Russian learner as «что» alone through its English 'what'
    (feedback 2026-11-23): with the word in the context, its own senses count."""
    bare = op._context_rule([{"sense": "bank"}])
    assert op._SOURCE_WORD_RULE not in bare
    for context in (
        {"source_term": "mikä"},
        {"target_term": "mikä", "learning_language": "fi"},
    ):
        rule = op._context_rule([None, context])
        assert rule.startswith(op._CONTEXT_RULE)
        assert op._SOURCE_WORD_RULE in rule
    assert "какой" in op._SOURCE_WORD_RULE
    assert "never add a sense the English word has" in op._SOURCE_WORD_RULE


def test_a_sentence_meaning_keeps_the_source_sentences_you():
    """'Sinä puhut hyvin suomea.' came back «Вы хорошо говорите по-фински.»
    from its English: the Finnish sentence decides ты or вы."""
    assert op._SOURCE_SENTENCE_RULE not in op._context_rule([{"source_term": "sinä"}])
    rule = op._context_rule([{"source_sentence": "Sinä puhut hyvin suomea."}])
    assert op._SOURCE_SENTENCE_RULE in rule
    assert "Russian ты" in rule
    both = op._context_rule(
        [{"source_sentence": "Sano 'talo'.", "keep_verbatim": ["talo"]}]
    )
    assert op._SOURCE_SENTENCE_RULE in both and "keep_verbatim" in both


@pytest.mark.asyncio
async def test_providers_put_the_instruction_in_the_prompt_the_model_sees():
    import json

    from kielo_shared.localization import TranslationItem

    seen: list[str] = []

    async def gen(prompt, user_prompt, variables):
        seen.append(prompt)
        if "payload" in variables:
            return json.dumps([{"id": 0, "text": "x"}])
        return "x"

    pinned = TranslationItem(text="Say 'talo'", role="plain", context={"keep_verbatim": ["talo"]})
    provider = op.OpenAIProvider(text_generator=gen)
    await provider.translate_batch([pinned], source_locale="en", target_locale="de")
    await provider._translate_per_item([pinned], source_locale="en", target_locale="de")
    assert len(seen) == 2
    assert all("binding instruction" in p for p in seen)


@pytest.mark.parametrize("code", sorted(LANGUAGE_DISPLAY_NAMES))
def test_every_support_language_is_named_in_the_prompt(code: str) -> None:
    assert op._language_name(code) == LANGUAGE_DISPLAY_NAMES[code]


def test_italian_is_named_not_left_as_the_word_it() -> None:
    assert op._language_name("it-IT") == "Italian"


@pytest.mark.parametrize(
    "code,name",
    [("et", "Estonian"), ("ko", "Korean"), ("bn", "Bengali"), ("hu", "Hungarian")],
)
def test_every_prompt_states_the_output_language_and_bars_the_course_language(
    code: str, name: str
) -> None:
    """Prod 2026-11-13: titles of a Finnish course asked for et/ko/bn/hu came back
    Finnish. The target must be named, the course language barred as output."""
    assert op._language_name(code) == name
    batch = op.batch_system_prompt(["plain"], "English", name)
    assert f"translate from English to {name}" in batch.replace("items to ", "")
    assert f"Write every `text` in {name} and nothing else" in batch
    assert f"do not translate into Finnish or Swedish unless {name} is that" in batch
    for role in ("plain", "html"):
        single = op._role_prompt(role, name)
        assert f"write every translation in {name} and nothing else" in single
        assert "do not translate into Finnish or Swedish" in single
    gloss = op._role_prompt("gloss", name)
    assert f"Output only the target language ({name})" in gloss


def test_a_finnish_target_is_not_told_to_avoid_finnish() -> None:
    plain = op._role_prompt("plain", "Finnish")
    assert "unless Finnish is that language" in plain


def test_a_word_gloss_prefers_everyday_words_and_the_imperfective_first():
    from kielo_shared.localization import openai_provider as op

    rule = op._context_rule([{"source_term": "sanoa"}])
    assert "never a bookish" in rule
    assert "imperfective infinitive first" in rule
    assert "never the perfective alone" in rule
    assert "bookish" not in op._context_rule([{}])


def test_a_sentence_meaning_does_not_invent_the_gender_of_han():
    from kielo_shared.localization import openai_provider as op

    rule = op._context_rule([{"source_sentence": "Hän puhuu suomea."}])
    assert "Finnish hän and Swedish hen do not say" in rule
    assert "hän and Swedish hen" not in op._context_rule([{"source_term": "hän"}])


def test_prose_naming_english_is_made_the_learners_language():
    """Russian learner, 2026-12-11: the English source said "In English, line by
    line:" and "as natural as English 'yeah'"; both reached Russian unchanged
    in meaning ("По-английски, строка за строкой") above lines already in Russian."""
    batch = op.batch_system_prompt(["plain", "html"], "English", "Russian")
    for prompt in (
        op._PLAIN_PROMPT.format(lang="Russian"),
        op._HTML_PROMPT.format(lang="Russian"),
        batch,
    ):
        assert "In English, line by line" in prompt
        assert "say 'in Russian'" in prompt
        assert "Never leave English as the learner's language" in prompt
    html_rule = batch.split("- html:")[1]
    assert "say 'in Russian'" in html_rule


def test_gloss_only_batch_does_not_carry_the_support_language_rule():
    assert "learner's own language" not in op.batch_system_prompt(
        ["gloss"], "English", "Russian"
    )


def test_batch_head_states_the_target_rule_once_for_every_role():
    system = op.batch_system_prompt(["plain", "gloss", "html"], "English", "Turkish")
    assert system.count("Write every `text` in Turkish and nothing else") == 1
    assert "If a text is already in Turkish, return it unchanged." in system
    assert (
        "Keep unchanged any `{{name}}`, `{{{{var}}}}`, `%s`, `<tag>`, `___` blank "
        "and quoted learning-language word." in system
    )
    # The engine feeds the system prompt to a LangChain template: no bare
    # brace may survive one more format pass (a bare `{name}` made every call
    # fail with "missing variables {'name'}").
    assert "{name}" in system.format() and "{{var}}" in system.format()
    assert "OUTPUT LANGUAGE" not in system
    assert "output ONLY" not in system
    html = op.batch_system_prompt(["html"], "English", "Turkish")
    assert "Write every `text` in Turkish" in html


def test_gloss_prompt_never_echoes_the_source_word():
    assert "Never output the learning-language word itself" in op._SOURCE_WORD_RULE
    assert "short description" in op._SOURCE_WORD_RULE
