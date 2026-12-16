"""The shared yes/no question: '?' explains, nothing else changes."""

import pytest
import typer

from dotdoctor.cli import prompt


def answers(monkeypatch, *values):
    asked = []
    queue = list(values)

    def fake_prompt(text, **kwargs):
        asked.append(text)
        return queue.pop(0)

    monkeypatch.setattr(prompt.typer, "prompt", fake_prompt)
    return asked


@pytest.mark.parametrize(
    ("value", "expected"),
    [("y", True), ("Yes", True), ("n", False), ("NO", False), ("", False)],
)
def test_ask_answers_like_confirm_and_defaults_to_no(monkeypatch, value, expected):
    asked = answers(monkeypatch, value)
    assert prompt.ask("Clean cache now?", explain=lambda: None) is expected
    assert asked == ["Clean cache now? [y/N/?]"]


def test_question_mark_explains_once_then_asks_plain_yes_or_no(monkeypatch, capsys):
    explained = []
    asked = answers(monkeypatch, " ? ", "?", "y")
    assert prompt.ask("Clean cache now?", explain=lambda: explained.append(1)) is True
    # Explaining twice shows nothing new, so the second question no longer offers it.
    assert explained == [1]
    assert asked == [
        "Clean cache now? [y/N/?]",
        "Clean cache now? [y/N]",
        "Clean cache now? [y/N]",
    ]
    assert "Error: invalid input" in capsys.readouterr().out


def test_unknown_answer_is_rejected_not_taken_as_no(monkeypatch, capsys):
    answers(monkeypatch, "maybe", "n")
    assert prompt.ask("Clean cache now?", explain=lambda: None) is False
    assert "Error: invalid input" in capsys.readouterr().out


def test_without_explanation_the_question_is_unchanged(monkeypatch):
    seen = []
    monkeypatch.setattr(
        prompt.typer, "confirm", lambda text, default: seen.append((text, default)) or True
    )
    assert prompt.ask("Reboot now?") is True
    assert seen == [("Reboot now?", False)]


def test_end_of_input_aborts_as_confirm_does(monkeypatch):
    def eof(text, **kwargs):
        raise typer.Abort()

    monkeypatch.setattr(prompt.typer, "prompt", eof)
    with pytest.raises(typer.Abort):
        prompt.ask("Clean cache now?", explain=lambda: None)
