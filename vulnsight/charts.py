"""Consistent encodings across dashboard views."""

import pandas as pd
import plotly.express as px
from plotly.graph_objects import Figure

from .risk import SEVERITIES

COLORS = dict(zip(SEVERITIES, ["#EF4444", "#F97316", "#EAB308", "#3B82F6", "#94A3B8"], strict=True))


def severity_chart(df: pd.DataFrame) -> Figure:
    counts = df.groupby("severity").size().reindex(SEVERITIES, fill_value=0)
    counts = counts[counts > 0].reset_index(name="findings")
    fig = px.pie(
        counts,
        names="severity",
        values="findings",
        color="severity",
        color_discrete_map=COLORS,
        hole=0.57,
        title="Findings by severity",
    )
    return fig.update_traces(sort=False, textinfo="value+percent").update_layout(height=330)


def asset_chart(df: pd.DataFrame, column: str, limit: int) -> Figure:
    names = df[column].value_counts().head(limit).index.tolist()
    counts = (
        df[df[column].isin(names)].groupby([column, "severity"]).size().reset_index(name="findings")
    )
    fig = px.bar(
        counts,
        y=column,
        x="findings",
        color="severity",
        orientation="h",
        category_orders={"severity": SEVERITIES, column: names},
        color_discrete_map=COLORS,
        title=f"Findings by {column}",
        labels={column: "", "findings": "Findings", "severity": "Severity"},
    )
    return fig.update_yaxes(type="category").update_layout(height=max(300, 150 + 34 * len(names)))
