"""Integration tests for analysis history, CRUD, deletion semantics, and analyst notes."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from backend.config import Settings
from backend.main import create_app
from tests.pe_fixtures import build_synthetic_pe


def test_empty_history_and_invalid_pagination_values(client: TestClient) -> None:
    empty = client.get("/api/v1/analyses")
    assert empty.status_code == 200
    assert empty.json() == {"items": [], "total": 0, "limit": 20, "offset": 0}

    assert client.get("/api/v1/analyses?limit=0").status_code == 422
    assert client.get("/api/v1/analyses?limit=101").status_code == 422
    assert client.get("/api/v1/analyses?offset=-1").status_code == 422
    assert client.get("/api/v1/analyses/99999").status_code == 404


def test_paginated_history_newest_first_ordering_and_reopen_persistence(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "history.sqlite3"
    settings = Settings(database_path=db_path, model_path=tmp_path / "missing.txt")

    created_ids: list[int] = []
    with TestClient(create_app(settings=settings)) as client_1:
        for idx in range(3):
            pe = build_synthetic_pe(is_pe64=(idx % 2 == 1))
            resp = client_1.post(
                "/api/v1/analyses",
                files={"file": (f"sample_{idx}.exe", pe, "application/octet-stream")},
            )
            assert resp.status_code == 201
            created_ids.append(resp.json()["id"])

    # Reopen a fresh app/engine against the same SQLite database.
    with TestClient(create_app(settings=settings)) as client_2:
        page1 = client_2.get("/api/v1/analyses?limit=2&offset=0").json()
        page2 = client_2.get("/api/v1/analyses?limit=2&offset=2").json()

        assert page1["total"] == 3
        assert page1["limit"] == 2
        assert page1["offset"] == 0
        assert [item["id"] for item in page1["items"]] == [created_ids[2], created_ids[1]]

        assert page2["total"] == 3
        assert [item["id"] for item in page2["items"]] == [created_ids[0]]


def test_analyst_notes_crud_trimming_validation_and_cascade_delete(
    client: TestClient,
) -> None:
    pe_bytes = build_synthetic_pe()
    analysis_id = client.post(
        "/api/v1/analyses",
        files={"file": ("note_target.exe", pe_bytes, "application/octet-stream")},
    ).json()["id"]

    # Reject non-string, missing, blank, and oversized notes on create and update.
    invalid_payloads: list[dict[str, object]] = [
        {"content": 123},
        {"content": True},
        {"content": None},
        {"content": ["list"]},
        {"content": {"nested": "obj"}},
        {},
        {"content": "   "},
        {"content": "x" * 2001},
    ]
    for bad in invalid_payloads:
        assert (
            client.post(f"/api/v1/analyses/{analysis_id}/notes", json=bad).status_code == 422
        )

    assert client.post("/api/v1/analyses/99999/notes", json={"content": "ok"}).status_code == 404

    # Create note with surrounding whitespace -> trimmed.
    create_note = client.post(
        f"/api/v1/analyses/{analysis_id}/notes",
        json={"content": "  Initial analyst observation.  "},
    )
    assert create_note.status_code == 201
    note = create_note.json()
    assert note["analysis_id"] == analysis_id
    assert note["content"] == "Initial analyst observation."
    note_id = note["id"]
    created_at = note["created_at"]

    for bad in invalid_payloads:
        assert client.patch(f"/api/v1/notes/{note_id}", json=bad).status_code == 422

    # Update note -> preserves created_at, updates content and updated_at.
    patch_note = client.patch(
        f"/api/v1/notes/{note_id}",
        json={"content": "  Updated observation.  "},
    )
    assert patch_note.status_code == 200
    updated = patch_note.json()
    assert updated["content"] == "Updated observation."
    assert updated["created_at"] == created_at
    assert updated["updated_at"] >= created_at

    # Verify note appears in GET /analyses/{id}.
    detail = client.get(f"/api/v1/analyses/{analysis_id}").json()
    assert len(detail["notes"]) == 1
    assert detail["notes"][0]["content"] == "Updated observation."

    # Delete note -> 204 empty body, subsequent PATCH/DELETE -> 404.
    del_note = client.delete(f"/api/v1/notes/{note_id}")
    assert del_note.status_code == 204
    assert del_note.content == b""
    assert client.patch(f"/api/v1/notes/{note_id}", json={"content": "nope"}).status_code == 404
    assert client.delete(f"/api/v1/notes/{note_id}").status_code == 404


def test_deleting_one_duplicate_analysis_preserves_shared_sample_and_other_analysis(
    client: TestClient,
) -> None:
    pe_bytes = build_synthetic_pe()
    a1 = client.post(
        "/api/v1/analyses",
        files={"file": ("dup1.exe", pe_bytes, "application/octet-stream")},
    ).json()
    a2 = client.post(
        "/api/v1/analyses",
        files={"file": ("dup2.exe", pe_bytes, "application/octet-stream")},
    ).json()

    # Attach a note to a1 to verify cascade delete on a1.
    note_resp = client.post(
        f"/api/v1/analyses/{a1['id']}/notes",
        json={"content": "Cascade test note"},
    )
    assert note_resp.status_code == 201
    note_id = note_resp.json()["id"]

    # Delete a1 -> 204 empty body, note cascaded, a2 and shared sample remain intact.
    del_a1 = client.delete(f"/api/v1/analyses/{a1['id']}")
    assert del_a1.status_code == 204
    assert del_a1.content == b""
    assert client.get(f"/api/v1/analyses/{a1['id']}").status_code == 404
    assert client.delete(f"/api/v1/notes/{note_id}").status_code == 404

    get_a2 = client.get(f"/api/v1/analyses/{a2['id']}")
    assert get_a2.status_code == 200
    assert get_a2.json()["sample"]["id"] == a2["sample"]["id"]

    # Delete a2 -> succeeds cleanly and leaves empty history.
    assert client.delete(f"/api/v1/analyses/{a2['id']}").status_code == 204
    assert client.get("/api/v1/analyses").json()["total"] == 0
