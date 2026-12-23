from test_api import register
from test_rbac import invite_user, login_user


def test_admin_can_upload_organization_document(client, monkeypatch):
    admin_headers = register(
        client,
        "knowledge_admin@example.com",
        "Knowledge Test Organization",
    )

    captured = {}

    def fake_upsert_org_chunks(org_id, chunks):
        captured["org_id"] = org_id
        captured["chunks"] = chunks

    monkeypatch.setattr(
        "app.routes_knowledge.upsert_org_chunks",
        fake_upsert_org_chunks,
    )

    response = client.post(
        "/knowledge/documents",
        files={
            "file": (
                "security_policy.txt",
                b"This organization requires multi-factor authentication.",
                "text/plain",
            )
        },
        headers=admin_headers,
    )

    assert response.status_code == 200
    assert response.json()["chunks_created"] >= 1
    assert captured["org_id"] > 0
    assert captured["chunks"][0]["source"] == "organization_document"
    assert "multi-factor authentication" in captured["chunks"][0]["text"]


def test_analyst_cannot_upload_organization_document(client):
    admin_headers = register(
        client,
        "knowledge_admin2@example.com",
        "Knowledge RBAC Organization",
    )

    invite_user(
        client,
        admin_headers,
        "knowledge_analyst@example.com",
        "analyst",
    )

    analyst_headers = login_user(
        client,
        "knowledge_analyst@example.com",
    )

    response = client.post(
        "/knowledge/documents",
        files={
            "file": (
                "policy.txt",
                b"Organization security policy.",
                "text/plain",
            )
        },
        headers=analyst_headers,
    )

    assert response.status_code == 403


def test_viewer_cannot_upload_organization_document(client):
    admin_headers = register(
        client,
        "knowledge_admin3@example.com",
        "Knowledge Viewer Organization",
    )

    invite_user(
        client,
        admin_headers,
        "knowledge_viewer@example.com",
        "viewer",
    )

    viewer_headers = login_user(
        client,
        "knowledge_viewer@example.com",
    )

    response = client.post(
        "/knowledge/documents",
        files={
            "file": (
                "policy.txt",
                b"Organization security policy.",
                "text/plain",
            )
        },
        headers=viewer_headers,
    )

    assert response.status_code == 403


def test_upload_rejects_unsupported_file_type(client):
    admin_headers = register(
        client,
        "knowledge_admin4@example.com",
        "Knowledge File Validation Organization",
    )

    response = client.post(
        "/knowledge/documents",
        files={
            "file": (
                "malware.exe",
                b"not an allowed document",
                "application/octet-stream",
            )
        },
        headers=admin_headers,
    )

    assert response.status_code == 400


def test_upload_rejects_empty_file(client):
    admin_headers = register(
        client,
        "knowledge_admin5@example.com",
        "Knowledge Empty File Organization",
    )

    response = client.post(
        "/knowledge/documents",
        files={
            "file": (
                "empty.txt",
                b"",
                "text/plain",
            )
        },
        headers=admin_headers,
    )

    assert response.status_code == 400