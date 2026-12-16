"""The yes/no question DotDoctor asks before it changes anything."""

from __future__ import annotations

from collections.abc import Callable

import typer


def ask(question: str, explain: Callable[[], None] | None = None) -> bool:
    """Ask a yes/no question that defaults to no.

    With ``explain``, ``?`` shows what yes would do and asks again, so nobody has
    to agree to a change they cannot see. A second explanation would show nothing
    new, so the repeated question is a plain yes or no. Without ``explain`` the
    question is unchanged.
    End of input raises ``typer.Abort``, as ``typer.confirm`` does.
    """
    if explain is None:
        return bool(typer.confirm(question, default=False))
    explained = False
    while True:
        choices = "[y/N]" if explained else "[y/N/?]"
        answer = typer.prompt(f"{question} {choices}", default="", show_default=False)
        answer = answer.strip().lower()
        if answer in {"y", "yes"}:
            return True
        if answer in {"", "n", "no"}:
            return False
        if answer == "?" and not explained:
            explain()
            explained = True
            continue
        typer.echo("Error: invalid input")
