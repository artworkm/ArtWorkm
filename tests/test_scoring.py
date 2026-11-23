from app.agents.scoring import score_incident, level_for


BASE = {
    "severity": "high",
    "avg_confidence": 0.9,
    "detection_count": 3,
}


def test_basic_score():
    result = score_incident(BASE, {}, {})

    assert result["score"] == 63
    assert result["level"] == "high"


def test_threat_intel_adds_points():
    result = score_incident(
        BASE,
        {"abuse_confidence_score": 90},
        {},
    )

    assert result["score"] == 78
    assert result["level"] == "critical"


def test_login_success_after_failures_is_critical():
    result = score_incident(
        BASE,
        {},
        {"login_success_after_failures": True},
    )

    assert result["score"] == 83
    assert result["level"] == "critical"


def test_score_is_clipped_to_100():
    facts = {
        "severity": "critical",
        "avg_confidence": 1.0,
        "detection_count": 500,
    }

    correlation = {
        "multi_stage": True,
        "categories": ["A", "B"],
        "login_success_after_failures": True,
    }

    result = score_incident(
        facts,
        {
            "abuse_confidence_score": 99,
            "otx_pulse_count": 3,
        },
        correlation,
        asset_criticality="critical",
    )

    assert result["score"] == 100


def test_level_boundaries():
    scores = (29, 30, 54, 55, 74, 75)

    expected = [
        "low",
        "medium",
        "medium",
        "high",
        "high",
        "critical",
    ]

    assert [level_for(score) for score in scores] == expected


def test_breakdown_explains_every_point():
    result = score_incident(BASE, {}, {})

    assert all(
        {"factor", "points", "reason"} <= set(item)
        for item in result["breakdown"]
    )
