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

RRF_K = 60
QUERY_COUNT = 3

SCHEMA = {
    "type": "object",
    "properties": {
        "queries": {
            "type": "array",
            "items": {"type": "string"},
            "minItems": QUERY_COUNT,
            "maxItems": QUERY_COUNT
        }
    },
    "required": ["queries"],
    "additionalProperties": False
}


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


def generate_queries(question):
    result = call_llm(
        system=(
            "You are a search query reformulation assistant. "
            "Generate exactly three concise alternative search queries. "
            "Preserve the original technical meaning. "
            "Use distinct wording where possible. "
            "Do not answer the question or introduce unrelated concepts. "
            "Return only the requested JSON."
        ),
        user=f"Original security question: {question}",
        schema=SCHEMA,
    )

    queries = result["queries"]

    if len(queries) != QUERY_COUNT:
        raise ValueError("LLM did not generate exactly three queries")

    return [q.strip() for q in queries if q.strip()]


def multi_query_search(question):
    alternatives = generate_queries(question)
    queries = [question] + alternatives

    scores = {}
    records = {}

    for query in queries:
        results = search(query, k=10)

        for rank, result in enumerate(results, start=1):
            key = (
                result.get("technique_id")
                or result.get("title")
                or result.get("name")
                or result.get("id")
            )

            if not key:
                continue

            scores[key] = scores.get(key, 0) + (
                1 / (RRF_K + rank)
            )

            if key not in records:
                records[key] = result

    ranked_keys = sorted(
        scores,
        key=lambda key: scores[key],
        reverse=True
    )

    return (
        [records[key] for key in ranked_keys[:5]],
        alternatives
    )


with open(FILE, encoding="utf-8") as f:
    items = json.load(f)

semantic_items = [
    item for item in items if "expect_cve_id" not in item
]

kev_items = [
    item for item in items if "expect_cve_id" in item
]

overall = {1: 0, 3: 0, 5: 0}
grouped = defaultdict(lambda: {1: 0, 3: 0, 5: 0})
group_totals = defaultdict(int)

print("===== MULTI-QUERY RRF EVALUATION =====")
print("Queries per question:", QUERY_COUNT + 1)
print("RRF constant:", RRF_K)

for number, item in enumerate(semantic_items, start=1):
    question = item["q"]
    group = category(item)

    print(
        f"\n[{number}/{len(semantic_items)}] "
        f"{question}",
        flush=True
    )

    try:
        results, alternatives = multi_query_search(question)

        print("  Alternatives:")
        for query in alternatives:
            print("   -", query)

    except Exception as exc:
        print("  ERROR:", str(exc))
        print("  Falling back to original query.")
        results = search(question, k=5)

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
            f"  MISS: Expected {expected}"
            f" | Retrieved: {references}"
        )


print("\n===== MULTI-QUERY SEMANTIC RESULTS =====")

for k, value in overall.items():
    percentage = value / len(semantic_items) * 100
    print(
        f"hit@{k}: {value}/{len(semantic_items)} "
        f"= {percentage:.1f}%"
    )

print("\n===== CATEGORY RESULTS =====")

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
    else:
        print(f"MISS: {expected} | Question: {item['q']}")

kev_total = len(kev_items)
kev_percentage = (
    kev_passed / kev_total * 100 if kev_total else 0
)

print(
    f"Exact CVE lookup: {kev_passed}/{kev_total} "
    f"= {kev_percentage:.1f}%"
)

print("\n===== DATASET SUMMARY =====")
print("Total questions:", len(items))
print("Semantic questions:", len(semantic_items))
print("CISA KEV questions:", kev_total)
