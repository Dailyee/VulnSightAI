"""Consistent encodings across dashboard views."""

import pandas as pd
import plotly.express as px
from plotly.graph_objects import Figure

from .analytics import open_ages, risk_points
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


def risk_scatter(df: pd.DataFrame) -> Figure:
    points = risk_points(df)
    fig = px.scatter(
        points,
        x="cvss",
        y="epss",
        color="severity",
        category_orders={"severity": SEVERITIES},
        color_discrete_map=COLORS,
        custom_data=["cve_id", "severity", "findings", "open_count", "images", "top_priority"],
        title="CVSS vs EPSS",
        labels={"cvss": "CVSS score", "epss": "EPSS probability", "severity": ""},
        render_mode="webgl" if len(points) > 1000 else "svg",
    )
    fig.update_traces(
        marker={"size": 9, "opacity": 0.78, "line": {"width": 0.6, "color": "#101827"}},
        hovertemplate=(
            "<b>%{customdata[0]}</b> · %{customdata[1]}<br>"
            "CVSS %{x:.1f} · EPSS %{y:.2%}<br>"
            "Findings %{customdata[2]} · Open %{customdata[3]}<br>"
            "Images %{customdata[4]} · Highest priority %{customdata[5]}<extra></extra>"
        ),
    )
    fig.update_xaxes(range=[-0.25, 10.25], dtick=2)
    fig.update_yaxes(range=[-0.035, 1.035], tickformat=".0%", dtick=0.2)
    return fig.update_layout(
        height=380,
        legend={"orientation": "h", "y": -0.25, "traceorder": "normal"},
        margin={"l": 12, "r": 20, "b": 12, "t": 64},
    )


def aging_chart(df: pd.DataFrame) -> Figure:
    counts = open_ages(df)
    fig = Figure()
    for level in SEVERITIES:
        if level in counts:
            fig.add_bar(
                x=counts.index.tolist(),
                y=counts[level].tolist(),
                name=level,
                marker_color=COLORS[level],
                hovertemplate="%{x} days · " + level + "<br>%{y:,} open<extra></extra>",
            )
    return fig.update_layout(
        title="Open findings by age",
        height=380,
        barmode="stack",
        xaxis={"title": "Days since first detection", "type": "category"},
        yaxis={
            "title": "Open findings",
            "rangemode": "tozero",
            "tickformat": ",d",
            "dtick": 1 if counts.sum(axis=1).max() < 6 else None,
            "minallowed": 0,
        },
        legend={"orientation": "h", "y": -0.25, "traceorder": "normal"},
        margin={"l": 12, "r": 20, "b": 12, "t": 64},
    )
