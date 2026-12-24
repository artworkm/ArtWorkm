import json
from collections import defaultdict
from pathlib import Path

from app.llm import call_llm
from app.rag.retrieve import search, search_kev_exact


FILE = (
    Path(__file__).resolve().parents[2]
    / "rag"
    / "eval_questions.json"
)

with open(FILE, encoding="utf-8") as f:
    items = json.load(f)


def category(item):
    if "expect_technique" in item:
        return "MITRE ATT&CK"

    playbooks = {
        "brute-force",
        "sql-injection",
        "ddos-dos",
        "port-scan",
        "botnet-c2",
        "web-attack",
    }

    if item.get("category") == "playbook":
        return "Playbooks"

    if item.get("expect_title", "").lower() in playbooks:
        return "Playbooks"

    return "OWASP documents"


def expected_kind(item):
    group = category(item)

    return {
        "MITRE ATT&CK": "technique",
        "OWASP documents": "doc",
        "Playbooks": "playbook",
    }[group]


def semantic_hit(results, item):
    for result in results:
        if "expect_technique" in item:
            if (result.get("technique_id") or "").startswith(
                item["expect_technique"]
            ):
                return True

        if "expect_title" in item:
            if item["expect_title"].lower() in (
                result.get("title") or ""
            ).lower():
                return True

    return False


schema = {
    "type": "object",
    "properties": {
        "kind": {
            "type": "string",
            "enum": ["technique", "doc", "playbook"]
        }
    },
    "required": ["kind"],
    "additionalProperties": False
}

system_prompt = (
    "Classify the security question by its intended knowledge source. "
    "technique = MITRE ATT&CK adversary behavior or technique. "
    "doc = OWASP security guidance, prevention, or secure coding. "
    "playbook = incident investigation, response, containment, or remediation. "
    "Choose the single best category. "
    "Return only the requested JSON."
)

semantic_items = [
    item for item in items if "expect_cve_id" not in item
]

kev_items = [
    item for item in items if "expect_cve_id" in item
]

overall = {1: 0, 3: 0, 5: 0}
grouped = defaultdict(lambda: {1: 0, 3: 0, 5: 0})
group_totals = defaultdict(int)

classification_correct = 0
confusion = defaultdict(lambda: defaultdict(int))

print("===== LLM-ROUTED RETRIEVAL EVALUATION =====")
print("Classifying each question before retrieval...\n")

for number, item in enumerate(semantic_items, start=1):
    result = call_llm(
        system=system_prompt,
        user=item["q"],
        schema=schema,
    )

    predicted = result["kind"]
    expected = expected_kind(item)

    if predicted not in {"technique", "doc", "playbook"}:
        raise ValueError(
            f"Invalid classification for question {number}: {predicted}"
        )

    confusion[expected][predicted] += 1

    if predicted == expected:
        classification_correct += 1
    else:
        print(
            f"CLASSIFICATION ERROR {number}: "
            f"expected={expected}, predicted={predicted}"
        )
        print(f"  Question: {item['q']}")

    results = search(item["q"], k=5, kind=predicted)
    group = category(item)

    group_totals[group] += 1

    for k in overall:
        if semantic_hit(results[:k], item):
            overall[k] += 1
            grouped[group][k] += 1

    if not semantic_hit(results, item):
        references = [
            r.get("technique_id")
            or r.get("title")
            or r.get("name")
            for r in results
        ]

        expected_answer = (
            item.get("expect_technique")
            or item.get("expect_title")
        )

        print(
            f"\nRETRIEVAL MISS {number}: {item['q']}"
            f"\n  Expected category: {expected}"
            f"\n  Predicted category: {predicted}"
            f"\n  Expected answer: {expected_answer}"
            f"\n  Retrieved: {references}"
        )


print("\n===== CLASSIFICATION RESULTS =====")

total_semantic = len(semantic_items)
classification_percentage = (
    classification_correct / total_semantic * 100
    if total_semantic else 0
)

print(
    f"Correct classifications: "
    f"{classification_correct}/{total_semantic} "
    f"= {classification_percentage:.1f}%"
)

print("\nConfusion matrix (expected rows, predicted columns):")

for expected in ("technique", "doc", "playbook"):
    print(
        f"  {expected:10} | "
        f"technique={confusion[expected]['technique']:2} "
        f"doc={confusion[expected]['doc']:2} "
        f"playbook={confusion[expected]['playbook']:2}"
    )


print("\n===== ROUTED SEMANTIC RETRIEVAL RESULTS =====")

for k, value in overall.items():
    percentage = value / total_semantic * 100
    print(
        f"hit@{k}: {value}/{total_semantic} "
        f"= {percentage:.1f}%"
    )


print("\n===== ROUTED CATEGORY RESULTS =====")

for group in sorted(group_totals):
    total = group_totals[group]
    print(f"\n{group}: {total} questions")

    for k in (1, 3, 5):
        value = grouped[group][k]
        percentage = value / total * 100
        print(
            f"  hit@{k}: {value}/{total} "
            f"= {percentage:.1f}%"
        )


print("\n===== CISA KEV EXACT LOOKUP =====")

kev_passed = 0

for item in kev_items:
    expected = item["expect_cve_id"]
    results = search_kev_exact(expected)

    matched = any(
        (result.get("cve_id") or "").upper() == expected.upper()
        for result in results
    )

    if matched:
        kev_passed += 1
        print(f"PASS: {expected}")
    else:
        print(f"MISS: {expected} | Question: {item['q']}")


kev_total = len(kev_items)
kev_percentage = (
    kev_passed / kev_total * 100 if kev_total else 0
)

print(
    f"\nExact CVE lookup: {kev_passed}/{kev_total} "
    f"= {kev_percentage:.1f}%"
)

print("\n===== DATASET SUMMARY =====")
print("Total questions:", len(items))
print("Semantic questions:", total_semantic)
print("CISA KEV questions:", kev_total)
