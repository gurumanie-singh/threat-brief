from scripts.textclean import one_line, plain_text, rest_of, shorten, split_sentences, summarise


def test_entities_are_decoded_even_when_escaped_twice():
    assert one_line("Breach &amp;amp; Recall") == "Breach & Recall"
    assert plain_text("Microsoft&#8217;s fix") == "Microsoft’s fix"


def test_feed_leftovers_are_removed():
    assert summarise("Calorie app Yazio has suffered a breach. [...]") == "Calorie app Yazio has suffered a breach."
    assert "appeared first" not in summarise("A real first sentence sits here. The post X appeared first on Y.")


def test_a_heading_is_never_the_summary():
    text = "View CSAF\n\nSummary\n\nA flaw in this controller lets anyone take it over."
    assert summarise(text) == "A flaw in this controller lets anyone take it over."
    assert summarise("TL;DR\n\nTeams store secrets badly in many places.") == "Teams store secrets badly in many places."
    assert summarise("[...]") == ""


def test_abbreviations_do_not_end_a_sentence():
    assert split_sentences("The U.S. Justice Department agreed. It is done.") == ["The U.S. Justice Department agreed.", "It is done."]


def test_shorten_prefers_a_full_sentence():
    assert shorten("First sentence here. " + "word " * 80, 60).endswith("…") or shorten("First sentence is this long one. Second.", 34) == "First sentence is this long one."
    assert len(shorten("word " * 100, 50)) <= 51


def test_a_repeated_sentence_is_shown_once():
    line = "Marketing platform Click took its service offline amid reports of unauthorized abuse."
    assert summarise(f"{line}\n\n{line} It said more.") == f"{line} It said more."


def test_text_cut_off_by_the_feed():
    whole = "Pull requests that nobody merged ran attacker code in open-source projects late last week."
    assert summarise(f"{whole} No stolen secret has been confirmed from") == whole
    assert summarise(f"{whole} Users should upgrade to version 26.15.1 and restart").endswith("and restart…")
    assert summarise("Attackers breached an analysis system at the US Central Intelligence Agency (CIA)").endswith("(CIA).")


def test_lists_of_flaws_are_not_prose():
    text = "CISA has added two new flaws to its catalog.\n\nCVE-2026-1111 Acme Box Path Traversal Vulnerability\n\nCVE-2026-2222 Acme Bag Vulnerability"
    assert summarise(text) == "CISA has added two new flaws to its catalog."


def test_the_rest_of_an_excerpt_is_short_and_new():
    first, second = "Acme said that intruders copied customer files in May.", "The company has since reset every password."
    text = f"{first} {second} It hired an outside firm.\n\n{first} Police are investigating the theft of the data.\n\n" + "More detail follows here. Another plain sentence with facts. " * 40
    summary = summarise(text)
    rest = rest_of(text, summary)
    assert summary == f"{first} {second}"
    assert rest[0] != summary and not any(first in part or second in part for part in rest)
    assert any("Police are investigating" in part for part in rest)
    assert sum(map(len, rest)) <= 600
