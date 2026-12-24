import json
from collections import defaultdict
from pathlib import Path

from app.rag.retrieve import search


FILE = (
    Path(__file__).resolve().parents[2]
    / "rag"
    / "eval_questions.json"
)

KINDS = ("technique", "doc", "playbook")
RRF_K = 60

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


def identity(result):
    if result.get("technique_id"):
        return ("technique", result["technique_id"])

    if result.get("title"):
        return ("title", result["title"])

    if result.get("name"):
        return ("name", result["name"])

    return ("id", result.get("id"))


def score_merge(category_results):
    merged = {}

    for results in category_results.values():
        for result in results:
            key = identity(result)

            if key not in merged or result["score"] > merged[key]["score"]:
                merged[key] = result

    return sorted(
        merged.values(),
        key=lambda result: result["score"],
        reverse=True
    )


def rrf_merge(category_results):
    scores = defaultdict(float)
    representatives = {}

    for results in category_results.values():
        for rank, result in enumerate(results, start=1):
            key = identity(result)
            scores[key] += 1 / (RRF_K + rank)

            if key not in representatives:
                representatives[key] = result

    ordered = sorted(
        scores,
        key=lambda key: scores[key],
        reverse=True
    )

    return [representatives[key] for key in ordered]


semantic_items = [
    item for item in items if "expect_cve_id" not in item
]

strategies = {
    "SCORE MERGE": score_merge,
    "RRF MERGE": rrf_merge,
}

overall = {
    name: {1: 0, 3: 0, 5: 0}
    for name in strategies
}

grouped = {
    name: defaultdict(lambda: {1: 0, 3: 0, 5: 0})
    for name in strategies
}

group_totals = defaultdict(int)

print("===== CATEGORY-BALANCED RETRIEVAL =====")

for number, item in enumerate(semantic_items, start=1):
    category_results = {
        kind: search(item["q"], k=10, kind=kind)
        for kind in KINDS
    }

    group = category(item)
    group_totals[group] += 1

    for name, merge_function in strategies.items():
        results = merge_function(category_results)

        for k in (1, 3, 5):
            if semantic_hit(results[:k], item):
                overall[name][k] += 1
                grouped[name][group][k] += 1

        if not semantic_hit(results[:5], item):
            if number in (4, 24, 27, 28, 60, 66, 68):
                references = [
                    result.get("technique_id")
                    or result.get("title")
                    or result.get("name")
                    for result in results[:5]
                ]

                print(
                    f"\n{ name } MISS {number}: {item['q']}"
                    f"\n  Expected: "
                    f"{item.get('expect_technique') or item.get('expect_title')}"
                    f"\n  Retrieved: {references}"
                )


for name in strategies:
    print(f"\n===== {name} RESULTS =====")

    for k in (1, 3, 5):
        value = overall[name][k]
        percentage = value / len(semantic_items) * 100

        print(
            f"hit@{k}: {value}/{len(semantic_items)} "
            f"= {percentage:.1f}%"
        )

    print("\nCategory results:")

    for group in sorted(group_totals):
        total = group_totals[group]
        print(f"\n{group}: {total}")

        for k in (1, 3, 5):
            value = grouped[name][group][k]
            percentage = value / total * 100

            print(
                f"  hit@{k}: {value}/{total} "
                f"= {percentage:.1f}%"
            )

print("\n===== BASELINE REFERENCE =====")
print("hit@1: 71.4%")
print("hit@3: 90.0%")
print("hit@5: 94.3%")
