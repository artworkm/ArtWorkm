
from qdrant_client.models import Filter, FieldCondition, MatchValue

from .embed import embed
from .store import get_client, COLLECTION, ORG_COLLECTION


def search(
    query: str,
    k: int = 5,
    kind: str | None = None
) -> list[dict]:

    qvec = embed(
        [query],
        prefix="search_query: "
    )[0]

    flt = (
        Filter(
            must=[
                FieldCondition(
                    key="kind",
                    match=MatchValue(value=kind)
                )
            ]
        )
        if kind else None
    )

    res = get_client().query_points(
        COLLECTION,
        query=qvec,
        limit=k,
        query_filter=flt,
        with_payload=True
    )

    out = []

    for p in res.points:
        item = dict(p.payload)
        item["score"] = round(p.score, 4)
        out.append(item)

    return out

def search_org(
    org_id: int,
    query: str,
    k: int = 5
) -> list[dict]:

    if org_id <= 0:
        raise ValueError("org_id must be a positive integer")

    qvec = embed(
        [query],
        prefix="search_query: "
    )[0]

    flt = Filter(
        must=[
            FieldCondition(
                key="org_id",
                match=MatchValue(value=org_id)
            )
        ]
    )

    res = get_client().query_points(
        ORG_COLLECTION,
        query=qvec,
        limit=k,
        query_filter=flt,
        with_payload=True
    )

    return [
        {**p.payload, "score": round(p.score, 4)}
        for p in res.points
    ]


def search_kev_exact(cve_id: str) -> list[dict]:
    import re

    cve_id = cve_id.strip().upper()

    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
        raise ValueError("Invalid CVE identifier")

    flt = Filter(
        must=[
            FieldCondition(
                key="kind",
                match=MatchValue(value="kev")
            ),
            FieldCondition(
                key="cve_id",
                match=MatchValue(value=cve_id)
            )
        ]
    )

    records, _ = get_client().scroll(
        collection_name=COLLECTION,
        scroll_filter=flt,
        limit=1,
        with_payload=True
    )

    return [dict(record.payload) for record in records]
