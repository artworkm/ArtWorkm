import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[2]
load_dotenv(ROOT / ".env")

sys.path.insert(0, str(ROOT / "backend"))

from app import models
from app.analyze import (
    ATTACK_HINT,
    QUERY_FOR_LABEL,
    AnalysisError,
    build_prompt,
    clean,
)
from app.llm import MODEL, call_llm
from app.rag.retrieve import search, search_org
from app.rag.store import ensure_org_collection
from app.schemas import AnalysisOut


CASES_FILE = ROOT / "data" / "analysis_eval_cases.json"
DEFAULT_OUTPUT = ROOT / "data" / "analysis_eval_results.json"


def evaluate_case(case: dict, org_id: int) -> dict:
    """Run real RAG and LLM analysis without application DB persistence."""

    event = models.SecurityEvent(
        id=-1,
        org_id=org_id,
        source_ip=case["source_ip"],
        dest_ip=case["dest_ip"],
        event_type=case["event_type"],
        username=case.get("username"),
        success=case.get("success"),
        features=case.get("features", {}),
        request_path=case.get("request_path"),
        timestamp=datetime.utcnow(),
    )

    detection = models.DetectionResult(
        id=-1,
        event_id=-1,
        model_name="Phase6G-Evaluation",
        predicted_label=case["label"],
        confidence=case["confidence"],
        severity=case["severity"],
        explanation=case["scenario"],
    )

    # Use a fixed note: no external threat-intelligence calls or DB writes.
    intel_note = {
        "ip": case["source_ip"],
        "note": "Evaluation mode: external threat intelligence disabled.",
    }

    label = detection.predicted_label
    query = QUERY_FOR_LABEL.get(
        label,
        f"{label} attack detection and mitigation",
    )

    ensure_org_collection()

    shared_results = search(query, k=6)
    org_results = search_org(
        org_id=org_id,
        query=query,
        k=6,
    )

    retrieved = sorted(
        shared_results + org_results,
        key=lambda item: item.get("score", 0),
        reverse=True,
    )[:6]

    source_records = []

    for index, source in enumerate(retrieved, start=1):
        source_records.append({
            "id": f"S{index}",
            "origin": clean(
                source.get("source") or source.get("kind"), 100
            ),
            "kind": clean(source.get("kind"), 100),
            "title": clean(source.get("title"), 200),
            "reference": clean(
                source.get("technique_id")
                or source.get("cve_id")
                or source.get("id"),
                100,
            ),
            "score": source.get("score"),
            "snippet": clean(source.get("text"), 1200),
        })

    prompt = build_prompt(
        detection,
        event,
        json.dumps(intel_note),
        retrieved,
    )

    raw_result = call_llm(
        __import__("app.analyze", fromlist=["SYSTEM_PROMPT"]).SYSTEM_PROMPT,
        prompt,
        AnalysisOut.model_json_schema(),
    )

    analysis = AnalysisOut.model_validate(raw_result).model_dump()

    valid_ids = {source["id"] for source in source_records}
    analysis["evidence_used"] = [
        source_id
        for source_id in analysis["evidence_used"]
        if source_id in valid_ids
    ]

    grounded = bool(analysis["evidence_used"])

    if not grounded:
        analysis["confidence"] = "low"

    return {
        "case_id": case["case_id"],
        "status": "success",
        "expected": {
            "label": case["label"],
            "techniques": case["expected_techniques"],
            "severity": case["expected_severity"],
            "scenario": case["scenario"],
        },
        "input": case,
        "analysis": analysis,
        "sources": source_records,
        "grounded": grounded,
        "model": MODEL,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Evaluate SentinelAI generated analysis."
    )
    parser.add_argument(
        "--org-id",
        type=int,
        required=True,
        help="Existing organization ID for organization-specific RAG.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="JSON output file path.",
    )
    args = parser.parse_args()

    if args.org_id <= 0:
        parser.error("--org-id must be a positive integer.")

    with CASES_FILE.open(encoding="utf-8-sig") as file:
        cases = json.load(file)

    results = []

    print(f"Model: {MODEL}")
    print(f"Organization ID: {args.org_id}")
    print(f"Evaluation cases: {len(cases)}")

    for index, case in enumerate(cases, start=1):
        print(
            f"\n[{index}/{len(cases)}] "
            f"{case['case_id']} - {case['label']}"
        )

        try:
            result = evaluate_case(case, args.org_id)
            print("Status: success")
            print("Grounded:", result["grounded"])
            print("Technique:", result["analysis"]["likely_attack_technique"])

        except Exception as exc:
            result = {
                "case_id": case["case_id"],
                "status": "error",
                "error": str(exc),
                "expected": {
                    "label": case["label"],
                    "techniques": case["expected_techniques"],
                    "severity": case["expected_severity"],
                },
            }
            print("Status: error -", exc)

        results.append(result)

    successful = sum(
        result["status"] == "success" for result in results
    )

    report = {
        "evaluation": "SentinelAI Phase 6G Generated Analysis",
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "model": MODEL,
        "org_id": args.org_id,
        "total_cases": len(cases),
        "successful_cases": successful,
        "failed_cases": len(cases) - successful,
        "results": results,
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)

    with args.output.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=2, ensure_ascii=False)

    print("\nEvaluation finished.")
    print(f"Successful: {successful}/{len(cases)}")
    print(f"Results saved to: {args.output}")


if __name__ == "__main__":
    main()
