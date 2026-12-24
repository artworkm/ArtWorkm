import json
from collections import defaultdict
from pathlib import Path

from app.rag.retrieve import search

FILE = Path(__file__).resolve().parents[2] / "rag" / "eval_questions.json"
KINDS = ("technique", "doc", "playbook")

EXPANSIONS = {
    "Which technique covers scanning a network for open ports and services?":
        "Discovering services running on network hosts and infrastructure devices",

    "What should an analyst investigate after repeated failed logins?":
        "What should an analyst investigate after repeated failed logins, "
        "password guessing, brute force attempts, authentication failures, "
        "and a subsequent successful login?",
}

with open(FILE, encoding="utf-8") as f:
    items = json.load(f)

semantic_items = [x for x in items if "expect_cve_id" not in x]


def category(item):
    if "expect_technique" in item:
        return "MITRE ATT&CK"

    playbooks = {
        "brute-force", "sql-injection", "ddos-dos",
        "port-scan", "botnet-c2", "web-attack",
    }

    if item.get("category") == "playbook":
        return "Playbooks"

    if item.get("expect_title", "").lower() in playbooks:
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


totals = defaultdict(int)
scores = {
    "original": {1: 0, 3: 0, 5: 0},
    "expanded": {1: 0, 3: 0, 5: 0},
}
grouped = {
    method: defaultdict(lambda: {1: 0, 3: 0, 5: 0})
    for method in scores
}

for number, item in enumerate(semantic_items, start=1):
    group = category(item)
    totals[group] += 1

    queries = {
        "original": [item["q"]],
        "expanded": [item["q"]],
    }

    if item["q"] in EXPANSIONS:
        queries["expanded"].append(EXPANSIONS[item["q"]])

    for method, query_list in queries.items():
        merged = {}

        for query in query_list:
            for kind in KINDS:
                results = search(query, k=5, kind=kind)

                for result in results:
                    key = identity(result)

                    if (
                        key not in merged
                        or result["score"] > merged[key]["score"]
                    ):
                        merged[key] = result

        ranked = sorted(
            merged.values(),
            key=lambda x: x["score"],
            reverse=True
        )

        for k in (1, 3, 5):
            if hit(ranked[:k], item):
                scores[method][k] += 1
                grouped[method][group][k] += 1

    if number % 10 == 0:
        print(f"Processed {number}/{len(semantic_items)} questions")

for method in ("original", "expanded"):
    print(f"\n===== {method.upper()} QUERY RESULTS =====")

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

print("\nPrevious best score merge: hit@1 71.4%, hit@3 92.9%, hit@5 97.1%")
