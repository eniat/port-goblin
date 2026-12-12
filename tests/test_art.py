import io

from rich.console import Console

from portgoblin import __version__
from portgoblin.output import art
from portgoblin.output.terminal import art_banner, art_lines, report_text


def test_art_fits_its_declared_width():
    assert all(len(line) <= art.ART_WIDTH for line in art.MASCOT)
    assert max(len(line) for line in art.MASCOT) == art.ART_WIDTH
    assert all(set(line) <= {"o", " "} for line in art.DOOR_MASK)
    assert len(art.DOOR_MASK) <= len(art.MASCOT)


def test_door_mask_only_marks_drawn_cells():
    marked = [
        (r, c) for r, line in enumerate(art.DOOR_MASK) for c, ch in enumerate(line) if ch == "o"
    ]
    assert marked  # the door is there
    assert all(c < len(art.MASCOT[r]) and art.MASCOT[r][c] != " " for r, c in marked)
    # The goblin is on the left, the door on the right.
    assert not art.is_door(len(art.MASCOT) // 2, 5)
    assert art.is_door(*marked[len(marked) // 2])


def test_layout_by_width():
    stacked = art.ART_WIDTH + 2 + max(len(x) for x in art.TITLE_PORT + art.TITLE_GOBLIN)
    one_line = art.ART_WIDTH + 2 + max(len(x) for x in art.TITLE_WIDE)
    assert one_line <= 140  # the one-line title fits a common wide terminal
    wide = [line.plain for line in art_lines(one_line)]
    assert any("8888888b." in line and ".d8888b." in line for line in wide)  # one-line title
    medium = [line.plain for line in art_lines(stacked)]
    title_starts = [line[art.ART_WIDTH + 2 :] for line in medium]
    assert sum(t.startswith("8888888b.") for t in title_starts) == 1  # "Port" once
    assert any(".d8888b." in line for line in medium)  # Goblin on its own lines
    assert all(len(line) <= stacked for line in medium)
    narrow = [line.plain for line in art_lines(stacked - 1)]
    assert narrow and not any("888" in line for line in narrow)
    assert art_lines(art.ART_WIDTH - 1) == []


def test_plain_banner_when_not_a_colour_terminal():
    buffer = io.StringIO()
    art_banner(Console(file=buffer, width=140, color_system=None, force_terminal=False))
    assert buffer.getvalue().strip() == f"PortGoblin {__version__} | Knocking on every door"


def test_art_on_a_colour_terminal():
    buffer = io.StringIO()
    art_banner(Console(file=buffer, width=140, force_terminal=True, color_system="truecolor"))
    value = buffer.getvalue()
    assert "⣿" in value or "⡇" in value  # braille from the mascot


def test_saved_reports_never_contain_the_art():
    from portgoblin.core.models import Report, ScanResult

    text = report_text(Report(source="import", scan=ScanResult()))
    assert "⣿" not in text


def test_title_uses_the_gradient_per_word():
    from portgoblin.output.terminal import TITLE_SHADES

    stacked = art.ART_WIDTH + 2 + max(len(x) for x in art.TITLE_PORT + art.TITLE_GOBLIN)
    lines = art_lines(stacked)
    starts = []
    for line in lines:
        for span in line.spans:
            if span.start >= art.ART_WIDTH and "bold #" in str(span.style):
                starts.append(str(span.style).split()[-1])
                break
    # Port's eight rows, then Goblin's eight rows, each from the lightest shade down.
    assert starts == TITLE_SHADES + TITLE_SHADES
