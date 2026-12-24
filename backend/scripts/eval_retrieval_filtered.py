import json
from collections import defaultdict
from pathlib import Path

from app.rag.retrieve import search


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


def kind_for(group):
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


semantic_items = [
    item for item in items if "expect_cve_id" not in item
]

overall = {1: 0, 3: 0, 5: 0}
grouped = defaultdict(lambda: {1: 0, 3: 0, 5: 0})
group_totals = defaultdict(int)

print("===== FILTERED SEMANTIC RETRIEVAL EVALUATION =====")

for number, item in enumerate(semantic_items, start=1):
    group = category(item)
    kind = kind_for(group)

    results = search(item["q"], k=5, kind=kind)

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

        expected = (
            item.get("expect_technique")
            or item.get("expect_title")
        )

        print(
            f"\nMISS: {item['q']}"
            f"\n  Category: {group}"
            f"\n  Filter kind: {kind}"
            f"\n  Expected: {expected}"
            f"\n  Retrieved: {references}"
        )


print("\n===== FILTERED OVERALL RESULTS =====")

for k, value in overall.items():
    percentage = value / len(semantic_items) * 100
    print(
        f"hit@{k}: {value}/{len(semantic_items)} "
        f"= {percentage:.1f}%"
    )

print("\n===== FILTERED CATEGORY RESULTS =====")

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

print("\n===== EXPERIMENT SUMMARY =====")
print("Semantic questions:", len(semantic_items))
print("Filter uses expected question category.")
print("KEV exact lookup is excluded.")
