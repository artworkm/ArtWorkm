import json
from collections import defaultdict
from pathlib import Path
from statistics import mean, pstdev

from app.rag.retrieve import search

FILE = Path(__file__).resolve().parents[2] / "rag" / "eval_questions.json"
KINDS = ("technique", "doc", "playbook")

with open(FILE, encoding="utf-8") as f:
    items = json.load(f)

semantic_items = [x for x in items if "expect_cve_id" not in x]


def category(item):
    if "expect_technique" in item:
        return "MITRE ATT&CK"
    if item.get("category") == "playbook":
        return "Playbooks"
    if item.get("expect_title", "").lower() in {
        "brute-force", "sql-injection", "ddos-dos",
        "port-scan", "botnet-c2", "web-attack",
    }:
        return "Playbooks"
    return "OWASP documents"


def hit(results, item):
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


def normalize(results, method):
    scores = [r["score"] for r in results]
    low, high = min(scores), max(scores)
    avg = mean(scores)
    deviation = pstdev(scores)

    normalized = []

    for result in results:
        item = dict(result)

        if method == "minmax":
            item["rank_score"] = (
                (item["score"] - low) / (high - low)
                if high > low else 0.5
            )
        elif method == "zscore":
            item["rank_score"] = (
                (item["score"] - avg) / deviation
                if deviation else 0.0
            )
        else:
            item["rank_score"] = item["score"]

        normalized.append(item)

    return normalized


METHODS = ("raw", "minmax", "zscore")
totals = defaultdict(int)
scores = {
    method: {1: 0, 3: 0, 5: 0}
    for method in METHODS
}
grouped = {
    method: defaultdict(lambda: {1: 0, 3: 0, 5: 0})
    for method in METHODS
}

for number, item in enumerate(semantic_items, start=1):
    group = category(item)
    totals[group] += 1

    category_results = {
        kind: search(item["q"], k=5, kind=kind)
        for kind in KINDS
    }

    for method in METHODS:
        merged = {}

        for results in category_results.values():
            for result in normalize(results, method):
                key = identity(result)

                if (
                    key not in merged
                    or result["rank_score"] > merged[key]["rank_score"]
                ):
                    merged[key] = result

        ranked = sorted(
            merged.values(),
            key=lambda x: x["rank_score"],
            reverse=True
        )

        for k in (1, 3, 5):
            if hit(ranked[:k], item):
                scores[method][k] += 1
                grouped[method][group][k] += 1

    if number % 10 == 0:
        print(f"Processed {number}/{len(semantic_items)} questions")

for method in METHODS:
    print(f"\n===== {method.upper()} MERGE =====")

    for k in (1, 3, 5):
        value = scores[method][k]
        print(
            f"hit@{k}: {value}/{len(semantic_items)} "
            f"= {value / len(semantic_items) * 100:.1f}%"
        )

    for group in sorted(totals):
        print(f"\n{group}:")
        for k in (1, 3, 5):
            value = grouped[method][group][k]
            print(
                f"  hit@{k}: {value}/{totals[group]} "
                f"= {value / totals[group] * 100:.1f}%"
            )

print("\nBaseline: hit@1 71.4%, hit@3 90.0%, hit@5 94.3%")
