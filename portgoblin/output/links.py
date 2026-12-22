"""Links that stay whole. rich folds a word that is longer than its column, which would split a
link in the terminal and in --save, so it could not be copied or clicked."""

from __future__ import annotations

import re

from rich.console import Console, ConsoleOptions, RenderableType, RenderResult
from rich.segment import Segment

LINK = re.compile(r"https?://\S+")
STAND_IN = 0xE000  # private use characters, never in a finding


def hold_links(text: str, room: int, links: dict[str, str]) -> str:
    """The text with every link longer than room replaced by a stand-in character on a line
    of its own. links collects what each character stands for."""

    def stand_in(match: re.Match[str]) -> str:
        if len(match[0]) <= room:
            return match[0]
        mark = chr(STAND_IN + len(links))
        links[mark] = match[0]
        start = match.start()
        return mark if start == 0 or text[start - 1] == "\n" else f"\n{mark}"

    return LINK.sub(stand_in, text)


class WholeLinks:
    """Prints a layout with its stand-in characters replaced by the links they stand for. Such
    a line runs past the edge instead of being folded."""

    def __init__(self, layout: RenderableType, links: dict[str, str]) -> None:
        self.layout = layout
        self.links = links

    def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
        for line in console.render_lines(self.layout, options):
            for index, segment in enumerate(line):
                mark = next((m for m in self.links if m in segment.text), None)
                if mark:
                    link = segment.text.split(mark)[0] + self.links[mark]
                    line = [*line[:index], Segment(link, segment.style)]
                    break
            yield from line
            yield Segment.line()


def print_layout(console: Console, layout: RenderableType, links: dict[str, str]) -> None:
    if links:
        console.print(WholeLinks(layout, links), crop=False)
    else:
        console.print(layout)
