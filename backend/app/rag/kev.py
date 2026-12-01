import logging

import requests
from qdrant_client.models import Filter, FieldCondition, MatchValue

from .store import (
    COLLECTION,
    ensure_collection,
    get_client,
    make_id,
    upsert_chunks,
)

log = logging.getLogger("sentinel.rag.kev")

KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)


def fetch_kev_catalog() -> list[dict]:
    """Download the current CISA KEV catalog."""
    response = requests.get(KEV_URL, timeout=60)
    response.raise_for_status()

    data = response.json()
    vulnerabilities = data.get("vulnerabilities")

    if not isinstance(vulnerabilities, list):
        raise ValueError("Invalid CISA KEV catalog format")

    return vulnerabilities


def get_existing_kev_ids() -> set[str]:
    """Retrieve existing CISA KEV CVE IDs from Qdrant."""
    client = get_client()

    existing_ids = set()
    offset = None

    kev_filter = Filter(
        must=[
            FieldCondition(
                key="source",
                match=MatchValue(value="cisa-kev")
            )
        ]
    )

    while True:
        points, next_offset = client.scroll(
            collection_name=COLLECTION,
            scroll_filter=kev_filter,
            limit=500,
            offset=offset,
            with_payload=["cve_id"],
            with_vectors=False,
        )

        for point in points:
            cve_id = point.payload.get("cve_id")
            if cve_id:
                existing_ids.add(cve_id)

        if next_offset is None:
            break

        offset = next_offset

    return existing_ids


def _make_chunk(vulnerability: dict) -> dict:
    """Convert a CISA KEV record into our existing chunk format."""
    cve_id = vulnerability["cveID"]

    text = (
        f"{cve_id} - "
        f"{vulnerability.get('vulnerabilityName', '')}\n"
        f"Vendor/Product: "
        f"{vulnerability.get('vendorProject', '')} "
        f"{vulnerability.get('product', '')}\n"
        f"{vulnerability.get('shortDescription', '')}\n"
        f"Required action: "
        f"{vulnerability.get('requiredAction', '')}\n"
        f"Known ransomware campaign use: "
        f"{vulnerability.get('knownRansomwareCampaignUse', 'Unknown')}"
    )

    return {
        "key": cve_id,
        "source": "cisa-kev",
        "text": text,
        "meta": {
            "kind": "kev",
            "cve_id": cve_id,
            "vendor": vulnerability.get("vendorProject", ""),
            "product": vulnerability.get("product", ""),
            "date_added": vulnerability.get("dateAdded", ""),
        },
    }


def refresh_kev() -> dict:
    """Download CISA KEV and insert only CVEs not already in Qdrant."""
    log.info("Starting CISA KEV refresh")

    ensure_collection()

    vulnerabilities = fetch_kev_catalog()
    existing_ids = get_existing_kev_ids()

    new_vulnerabilities = [
        vulnerability
        for vulnerability in vulnerabilities
        if vulnerability.get("cveID")
        and vulnerability["cveID"] not in existing_ids
    ]

    chunks = [
        _make_chunk(vulnerability)
        for vulnerability in new_vulnerabilities
    ]

    if chunks:
        upsert_chunks(chunks)

    result = {
        "catalog_total": len(vulnerabilities),
        "existing_count": len(existing_ids),
        "new_count": len(chunks),
        "inserted_count": len(chunks),
    }

    log.info("KEV refresh completed: %s", result)

    return result