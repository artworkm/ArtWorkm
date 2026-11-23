SEV_BASE = {
    "none": 0,
    "low": 15,
    "medium": 35,
    "high": 55,
    "critical": 75,
}

ASSET_ADJ = {
    "low": -5,
    "medium": 0,
    "high": 5,
    "critical": 10,
}


def level_for(score: int) -> str:
    if score < 30:
        return "low"
    if score < 55:
        return "medium"
    if score < 75:
        return "high"
    return "critical"


def score_incident(
    facts: dict,
    intel: dict,
    correlation: dict,
    asset_criticality: str = "medium",
) -> dict:
    parts = []

    def add(factor: str, points: int, reason: str):
        if points:
            parts.append({
                "factor": factor,
                "points": int(points),
                "reason": reason,
            })

    sev = facts.get("severity", "medium")
    add(
        "base severity",
        SEV_BASE.get(sev, 35),
        f"highest detection severity is {sev}",
    )

    avg = facts.get("avg_confidence")
    if avg is not None:
        add(
            "detector confidence",
            max(0, min(10, round((avg - 0.5) * 20))),
            f"average detector confidence {avg:.2f}",
        )

    n = facts.get("detection_count", 0)
    add(
        "volume",
        10 if n >= 100 else 7 if n >= 20 else 4 if n >= 5 else 0,
        f"{n} detections in this incident",
    )

    intel_pts, reasons = 0, []

    abuse = intel.get("abuse_confidence_score")
    if abuse is not None:
        if abuse >= 75:
            intel_pts += 15
            reasons.append(f"AbuseIPDB confidence {abuse}%")
        elif abuse >= 25:
            intel_pts += 7
            reasons.append(f"AbuseIPDB confidence {abuse}%")

    if intel.get("otx_pulse_count", 0) > 0:
        intel_pts += 5
        reasons.append(f"{intel['otx_pulse_count']} OTX pulses")

    add(
        "threat intelligence",
        min(intel_pts, 15),
        ", ".join(reasons),
    )

    if correlation.get("multi_stage"):
        add(
            "multi-stage activity",
            10,
            "several attack types from the same IP: "
            + ", ".join(correlation.get("categories", [])),
        )

    if correlation.get("login_success_after_failures"):
        add(
            "possible compromise",
            20,
            "a successful login followed repeated failures from this IP",
        )

    add(
        "asset criticality",
        ASSET_ADJ.get(asset_criticality, 0),
        f"asset criticality assumed {asset_criticality} "
        "(asset inventory arrives in Phase 5)",
    )

    score = max(
        0,
        min(100, sum(p["points"] for p in parts)),
    )

    return {
        "score": score,
        "level": level_for(score),
        "breakdown": parts,
    }
