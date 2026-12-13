from datetime import date, timedelta

import pytest

from vulnsight.data import validate
from vulnsight.risk import enrich


@pytest.mark.parametrize(
    "score,label",
    [
        (0, "None"),
        (0.1, "Low"),
        (3.9, "Low"),
        (4, "Medium"),
        (6.9, "Medium"),
        (7, "High"),
        (8.9, "High"),
        (9, "Critical"),
        (10, "Critical"),
    ],
)
def test_severity(snapshot, score, label):
    assert enrich(validate(snapshot.assign(cvss=score))).severity.eq(label).all()


@pytest.mark.parametrize(
    "cvss,epss,kev,exposed,priorities,trigger",
    [
        (0, 0, False, False, ["P4", "P4"], "CVSS <"),
        (4, 0.199, False, False, ["P3", "P3"], "CVSS ≥ 4"),
        (7, 0, False, False, ["P2", "P2"], "CVSS ≥ 7"),
        (1, 0.2, False, False, ["P2", "P2"], "EPSS ≥ 20%"),
        (9, 0, False, True, ["P1", "P2"], "CVSS ≥ 9"),
        (9, 0, False, False, ["P2", "P2"], "CVSS ≥ 7"),
        (1, 0.5, False, True, ["P1", "P2"], "EPSS ≥ 50%"),
        (10, 1, True, True, ["P1", "P1"], "KEV"),
    ],
)
def test_priorities(snapshot, cvss, epss, kev, exposed, priorities, trigger):
    df = enrich(validate(snapshot.assign(cvss=cvss, epss=epss, kev=kev, exposed=exposed)))
    assert df.priority.tolist() == priorities
    assert trigger in df.reason.iloc[0]


@pytest.mark.parametrize("cvss,days", [(9, 7), (7, 30), (4, 60), (0, 90)])
def test_sla_boundary(snapshot, cvss, days):
    df = validate(snapshot.head(1).assign(cvss=cvss))
    due = date(2025, 1, 1) + timedelta(days=days)
    assert not enrich(df, due).overdue.any()
    assert enrich(df, due + timedelta(days=1)).overdue.all()


def test_resolved_age(snapshot):
    df = enrich(validate(snapshot.assign(status="Resolved", resolved_date="2025-02-10")))
    assert df.age_days.tolist() == [40, 38]
    assert not df.overdue.any()
