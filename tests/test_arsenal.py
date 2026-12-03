"""Arsenal invariants: 100 abilities, ten classes, unique tags, wired into the prompt."""
from app import arsenal, doctrine


def test_exactly_100_across_ten_classes():
    assert arsenal.count() == 100
    assert len(arsenal.CLASSES) == 10
    assert all(len(v) == 10 for v in arsenal.CLASSES.values())


def test_tags_unique_and_ordered():
    tags = [t for group in arsenal.CLASSES.values() for t, _ in group]
    assert len(set(tags)) == 100
    assert tags[0].startswith("q") and tags[-1].startswith("z")


def test_prompt_header_carries_identity_and_arsenal():
    h = doctrine.prompt_header()
    assert "Exploit Specialist" in h
    assert "not a persona" in h
    assert "zero-days" in h.lower()
    for tag in ("q01", "w53", "z100"):
        assert tag in h
