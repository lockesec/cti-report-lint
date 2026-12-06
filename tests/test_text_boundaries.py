"""Sentence boundaries, emphasis, citations and attribution cues in the judgment rules."""
from __future__ import annotations

import pytest

from cti_report_lint import identifiers
from cti_report_lint import standards as S


def _problems(text):
    return [p for _, p, _ in S.judgment_locations(text)]


# -- Markdown underscore emphasis must not hide a term from the regexes ----------

@pytest.mark.parametrize("text", [
    "The loss is _guaranteed_ by design.",
    "The loss is __guaranteed__ by design.",
    "It is _definitely_ the same actor.",
    "We are _100% certain_ of this.",
])
def test_underscore_emphasis_does_not_hide_an_absolute(text):
    assert S.ABSOLUTE in _problems(text)


def test_underscore_emphasis_does_not_hide_a_hedge():
    assert S.HEDGE in _problems("The actor is _likely to very likely_ reused.")
    assert S.HEDGE in _problems("The actor is __likely or very likely__ reused.")


@pytest.mark.parametrize("text", ["It is _very likely_ the same actor.", "It is __very likely__ the same actor."])
def test_underscore_emphasis_does_not_hide_a_band_term(text):
    assert [t for _, t, _ in S.prose_terms(text)] == ["very likely"]


def test_a_term_inside_a_snake_case_identifier_is_not_a_term():
    assert _problems("ctype: VALUE_MISMATCH | TIME_IMPOSSIBLE | is_guaranteed | definitely_not") == []
    assert S.prose_terms("the very_likely_flag and a_probable_cause") == []


def test_a_term_inside_a_longer_word_is_still_not_a_term():
    assert S.prose_terms("The unlikelyhood and probablyish are not terms.") == []
    assert _problems("A preguaranteed and definitelyx thing.") == []


# -- attribution cues -------------------------------------------------------------

def test_a_bare_telemetry_mention_does_not_attribute_our_judgment():
    assert S.BARE_PCT in _problems("Our telemetry is thin, but we assess with 90% confidence it is one actor.")
    assert [t for _, t, _ in S.prose_terms("Our telemetry is thin, and it is very likely one actor.")] == ["very likely"]


@pytest.mark.parametrize("text", [
    "Per vendor telemetry we estimate 60% coverage of the botnet.",
    "We estimate 90% of intrusions start by phish, per Mandiant.",
])
def test_a_named_source_still_attributes(text):
    assert _problems(text) == []


def test_per_as_a_unit_does_not_attribute_our_judgment():
    assert S.BARE_PCT in _problems("It reached 3 hosts per site, and we assess with 90% confidence it is one actor.")


# -- sentence boundaries: headings and table rows ---------------------------------

def test_a_heading_does_not_bleed_into_the_next_sentence_for_percentages():
    assert S.BARE_PCT in _problems("## Threat reports\nWe assess with 90% confidence it is one actor.")


def test_a_heading_does_not_bleed_into_the_exploited_claim():
    kev = identifiers.KevRef(version="t", ids=set())
    text = "## Threat reports\nCVE-2024-1234 is actively exploited in the wild.\n"
    assert any("CISA KEV" in m for _, m in identifiers.check(text, None, kev))


def test_table_rows_do_not_share_an_attribution():
    text = "| claim | note |\n|---|---|\n| vendor reports growth | 30% |\n| we assess | 90% confidence |\n"
    assert S.BARE_PCT in _problems(text)


def test_table_rows_do_not_share_a_citation():
    text = "| a | b |\n| It is very likely [f1] | x |\n| It is very likely | y |\n"
    off = text.rindex("very likely")
    assert S.citation_index(text)(off) == []
    assert S.citation_index(text)(text.index("very likely")) == ["f1"]


def test_hard_wrapped_prose_is_still_one_sentence():
    assert S.BARE_PCT in _problems("We assess with\n90% confidence that the tooling is shared.")


# -- defanged indicators are not citations ----------------------------------------

@pytest.mark.parametrize("text", [
    "The host evil[dot]com is very likely the staging server.",
    "Mail to user[at]example[dot]com is very likely a lure.",
])
def test_a_defanged_indicator_is_not_a_citation(text):
    assert S.citation_index(text)(text.index("very likely")) == []


def test_a_citation_after_a_word_still_counts():
    text = "It is very likely[f1]. Next."
    assert S.citation_index(text)(text.index("very")) == ["f1"]


# -- "almost" / "nearly" excuse only the band term --------------------------------

@pytest.mark.parametrize("text", [
    "The loss was almost guaranteed.",
    "It is nearly impossible to confirm.",
    "It was almost definitely staged.",
])
def test_almost_does_not_excuse_other_absolutes(text):
    assert S.ABSOLUTE in _problems(text)


def test_almost_certainly_is_still_a_band_term_not_an_absolute():
    assert S.ABSOLUTE not in _problems("It was almost certainly staged.")
    assert S.ABSOLUTE not in _problems("It was nearly\ncertainly staged.")


def test_there_is_one_sentence_splitter():
    assert not hasattr(S, "_sentences")
    assert not hasattr(S, "_BOUNDARY_RE")
    assert not hasattr(identifiers, "_SENT")
