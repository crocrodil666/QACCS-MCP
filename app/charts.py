"""Structured chart payloads for the Lab chatbox.

Every tool can return chart data with explicit labels, units and values. The
Lab renders `chart` directly; text-only clients still get the summary.
"""
from __future__ import annotations

from typing import Any, Iterable, Sequence

from .models import Chart, Series


def series(name: str, values: Sequence[float], unit: str,
           uncertainty: Sequence[float] | None = None,
           kind: str = "line") -> Series:
    vals = [float(v) if v is not None else 0.0 for v in values]
    unc = [float(u) for u in uncertainty] if uncertainty is not None else None
    if unc is not None and len(unc) != len(vals):
        unc = None
    return Series(name=name, unit=unit, values=vals, uncertainty=unc, kind=kind)  # type: ignore[arg-type]


def chart(title: str, labels: Sequence[str], series_list: Iterable[Series],
          chart_type: str = "line", x_label: str = "", x_unit: str = "",
          notes: str = "") -> Chart:
    return Chart(type=chart_type, title=title, labels=[str(x) for x in labels],  # type: ignore[arg-type]
                 x_label=x_label, x_unit=x_unit, series=list(series_list), notes=notes)


def bar_compare(title: str, labels: Sequence[str], values: Sequence[float],
                unit: str, name: str, notes: str = "") -> Chart:
    return chart(title, labels, [series(name, values, unit, kind="bar")],
                 chart_type="bar", notes=notes)


def quantiles(values: Sequence[float], probs: Sequence[float] = (0.05, 0.5, 0.95)) -> dict[str, float]:
    import numpy as np

    arr = np.asarray(list(values), dtype=float)
    if arr.size == 0:
        return {f"q{p}": 0.0 for p in probs}
    return {f"q{p}": float(np.quantile(arr, p)) for p in probs}


def to_rows(labels: Sequence[str], columns: dict[str, Sequence[float]]) -> list[dict[str, Any]]:
    rows = []
    for i, label in enumerate(labels):
        row: dict[str, Any] = {"label": label}
        for name, vals in columns.items():
            row[name] = float(vals[i]) if i < len(vals) else None
        rows.append(row)
    return rows
