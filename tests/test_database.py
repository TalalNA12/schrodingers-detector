"""Tests for SQLite infrastructure, ORM models, constraints, and relationships."""

from __future__ import annotations

from datetime import UTC
from pathlib import Path

import pytest
from sqlalchemy import Engine, inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.database.connection import create_db_engine, create_session_factory
from backend.database.models import Analysis, AnalystNote, ModelVersion, Sample


def _sample_sha256(char: str = "a") -> str:
    return char * 64


def _make_analysis(
    *,
    sample_id: int,
    model_id: int | None = None,
    filename: str = "fixture.exe",
    prediction_status: str = "not_evaluated",
    verdict: str | None = None,
    ransomware_score: float | None = None,
) -> Analysis:
    return Analysis(
        sample_id=sample_id,
        model_id=model_id,
        filename=filename,
        status="complete",
        prediction_status=prediction_status,
        verdict=verdict,
        ransomware_score=ransomware_score,
        headers={"architecture": "PE32", "section_count": 2},
        sections=[{"name": ".text", "raw_offset": 512, "raw_size": 512}],
        imports=[{"dll_name": "KERNEL32.dll", "function_name": "ExitProcess"}],
        feature_vector={"file_size": 1024, "is_pe64": 0},
        feature_schema_version="pe-v1",
        image_png=b"\x89PNG\r\n\x1a\n",
        duration_ms=12.5,
    )


def test_init_db_creates_all_four_tables(db_engine: Engine) -> None:
    inspector = inspect(db_engine)
    tables = set(inspector.get_table_names())
    assert tables == {"samples", "analyses", "model_versions", "analyst_notes"}


def test_sqlite_foreign_keys_pragma_is_enabled(db_session: Session) -> None:
    fk_enabled = db_session.execute(text("PRAGMA foreign_keys;")).scalar_one()
    assert fk_enabled == 1


def test_persistence_survives_fresh_session_and_engine_reopen(
    temp_db_path: Path,
) -> None:
    engine_1 = create_db_engine(temp_db_path)
    from backend.database.connection import init_db

    init_db(engine_1)
    factory_1 = create_session_factory(engine_1)

    with factory_1() as session_1:
        sample = Sample(sha256=_sample_sha256("a"), file_size=1024, architecture="PE32")
        session_1.add(sample)
        session_1.flush()

        analysis = _make_analysis(sample_id=sample.id, model_id=None)
        session_1.add(analysis)
        session_1.commit()
        sample_id = sample.id
        analysis_id = analysis.id

    # Retrieve from a genuinely new session on the same engine.
    with factory_1() as session_2:
        from_new_session = session_2.get(Analysis, analysis_id)
        assert from_new_session is not None
        assert from_new_session.sample_id == sample_id
        assert from_new_session.model_id is None
        assert from_new_session.prediction_status == "not_evaluated"
        assert from_new_session.sample.sha256 == _sample_sha256("a")

    engine_1.dispose()

    # Reopen the same temporary database file with a fresh engine and session.
    engine_2 = create_db_engine(temp_db_path)
    try:
        factory_2 = create_session_factory(engine_2)
        with factory_2() as session_3:
            reopened = session_3.get(Analysis, analysis_id)
            assert reopened is not None
            assert reopened.sample.sha256 == _sample_sha256("a")
            assert reopened.filename == "fixture.exe"
    finally:
        engine_2.dispose()


def test_utc_timestamps_roundtrip_as_timezone_aware_utc(db_engine: Engine) -> None:
    factory = create_session_factory(db_engine)
    with factory() as session_1:
        sample = Sample(sha256=_sample_sha256("0"), file_size=512, architecture="PE32")
        session_1.add(sample)
        session_1.flush()

        analysis = _make_analysis(sample_id=sample.id)
        session_1.add(analysis)
        session_1.flush()

        note = AnalystNote(analysis_id=analysis.id, content="UTC timestamp test.")
        session_1.add(note)
        session_1.commit()
        sample_id = sample.id
        analysis_id = analysis.id
        note_id = note.id

    with factory() as session_2:
        persisted_sample = session_2.get(Sample, sample_id)
        persisted_analysis = session_2.get(Analysis, analysis_id)
        persisted_note = session_2.get(AnalystNote, note_id)

        assert persisted_sample is not None
        assert persisted_analysis is not None
        assert persisted_note is not None

        for ts in (
            persisted_sample.created_at,
            persisted_analysis.created_at,
            persisted_note.created_at,
            persisted_note.updated_at,
        ):
            assert ts.tzinfo == UTC
            assert ts.isoformat().endswith("+00:00")


def test_duplicate_sha256_sample_rejected(db_session: Session) -> None:
    db_session.add(Sample(sha256=_sample_sha256("b"), file_size=512, architecture="PE32"))
    db_session.commit()

    db_session.add(Sample(sha256=_sample_sha256("b"), file_size=512, architecture="PE32"))
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


def test_foreign_key_enforcement_rejects_orphan_analysis(db_session: Session) -> None:
    orphan = _make_analysis(sample_id=99999)
    db_session.add(orphan)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


def test_analysis_deletion_cascades_to_notes_and_sample_delete_is_restricted(
    db_session: Session,
) -> None:
    sample = Sample(sha256=_sample_sha256("c"), file_size=2048, architecture="PE32+")
    db_session.add(sample)
    db_session.flush()

    analysis = _make_analysis(sample_id=sample.id)
    db_session.add(analysis)
    db_session.flush()

    note = AnalystNote(analysis_id=analysis.id, content="Synthetic benign fixture note.")
    db_session.add(note)
    db_session.commit()

    note_id = note.id
    analysis_id = analysis.id

    # Deleting a sample with existing analyses must be rejected by FK RESTRICT.
    db_session.delete(sample)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    # Re-fetch and delete the analysis: should cascade to analyst_notes.
    persisted_analysis = db_session.get(Analysis, analysis_id)
    assert persisted_analysis is not None
    db_session.delete(persisted_analysis)
    db_session.commit()

    assert db_session.get(Analysis, analysis_id) is None
    assert db_session.get(AnalystNote, note_id) is None

    # Now that no analyses reference the sample, deleting the sample succeeds.
    persisted_sample = db_session.get(Sample, sample.id)
    assert persisted_sample is not None
    db_session.delete(persisted_sample)
    db_session.commit()
    assert db_session.get(Sample, sample.id) is None


def test_model_version_relationship_and_delete_restriction(db_session: Session) -> None:
    sample = Sample(sha256=_sample_sha256("d"), file_size=4096, architecture="PE32+")
    model = ModelVersion(
        name="lightgbm",
        version="0.1.0",
        artifact_sha256=_sample_sha256("e"),
        feature_schema_version="pe-v1",
        metrics={"roc_auc": 0.95},
    )
    db_session.add_all([sample, model])
    db_session.flush()

    analysis = _make_analysis(
        sample_id=sample.id,
        model_id=model.id,
        prediction_status="complete",
        verdict="benign",
        ransomware_score=0.05,
    )
    db_session.add(analysis)
    db_session.commit()

    assert analysis.model_version is not None
    assert analysis.model_version.name == "lightgbm"

    # Model metadata cannot be deleted while referenced by an analysis.
    db_session.delete(model)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


@pytest.mark.parametrize(
    "invalid_sha256",
    [
        "A" * 64,  # uppercase hex
        "g" * 64,  # non-hex character
        "a" * 63,  # too short
        "a" * 65,  # too long
    ],
)
def test_sha256_format_constraints_reject_invalid_values(
    db_session: Session, invalid_sha256: str
) -> None:
    db_session.add(Sample(sha256=invalid_sha256, file_size=1024, architecture="PE32"))
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()

    db_session.add(
        ModelVersion(
            name="lightgbm",
            version="0.1.0",
            artifact_sha256=invalid_sha256,
            feature_schema_version="pe-v1",
            metrics=None,
        )
    )
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


def test_complete_prediction_requires_verdict_score_and_model_id(
    db_session: Session,
) -> None:
    sample = Sample(sha256=_sample_sha256("f"), file_size=1024, architecture="PE32")
    model = ModelVersion(
        name="lightgbm",
        version="0.1.1",
        artifact_sha256="0123456789abcdef" * 4,
        feature_schema_version="pe-v1",
        metrics=None,
    )
    db_session.add_all([sample, model])
    db_session.commit()

    sample_id = sample.id
    model_id = model.id

    incomplete_cases = [
        {"model_id": None, "verdict": "benign", "ransomware_score": 0.1},
        {"model_id": model_id, "verdict": None, "ransomware_score": 0.1},
        {"model_id": model_id, "verdict": "benign", "ransomware_score": None},
    ]
    for case in incomplete_cases:
        db_session.add(
            _make_analysis(
                sample_id=sample_id,
                prediction_status="complete",
                **case,
            )
        )
        with pytest.raises(IntegrityError) as exc_info:
            db_session.commit()
        assert "ck_analyses_prediction_consistency" in str(exc_info.value)
        db_session.rollback()

    # Parent records remain persisted across rollbacks.
    assert db_session.get(Sample, sample_id) is not None
    assert db_session.get(ModelVersion, model_id) is not None

    # A valid completed prediction with all required fields succeeds.
    valid_complete = _make_analysis(
        sample_id=sample_id,
        model_id=model_id,
        prediction_status="complete",
        verdict="ransomware",
        ransomware_score=0.87,
    )
    db_session.add(valid_complete)
    db_session.commit()
    assert valid_complete.id is not None


def test_not_evaluated_and_error_prediction_states_and_model_provenance(
    db_session: Session,
) -> None:
    sample = Sample(sha256="0123456789abcdef" * 4, file_size=1024, architecture="PE32")
    model = ModelVersion(
        name="lightgbm",
        version="0.1.2",
        artifact_sha256=_sample_sha256("1"),
        feature_schema_version="pe-v1",
        metrics=None,
    )
    db_session.add_all([sample, model])
    db_session.flush()

    not_eval = _make_analysis(
        sample_id=sample.id,
        model_id=None,
        prediction_status="not_evaluated",
        verdict=None,
        ransomware_score=None,
    )
    err_without_model = _make_analysis(
        sample_id=sample.id,
        model_id=None,
        prediction_status="error",
        verdict=None,
        ransomware_score=None,
    )
    err_with_model = _make_analysis(
        sample_id=sample.id,
        model_id=model.id,
        prediction_status="error",
        verdict=None,
        ransomware_score=None,
    )
    db_session.add_all([not_eval, err_without_model, err_with_model])
    db_session.commit()

    assert err_with_model.model_id == model.id

    invalid_error = _make_analysis(
        sample_id=sample.id,
        model_id=model.id,
        prediction_status="error",
        verdict="benign",
        ransomware_score=0.1,
    )
    db_session.add(invalid_error)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


def test_transaction_atomicity_rolls_back_new_sample_when_analysis_fails(
    temp_db_path: Path,
) -> None:
    from sqlalchemy import select

    from backend.database import crud
    from backend.database.connection import init_db

    engine = create_db_engine(temp_db_path)
    init_db(engine)
    factory = create_session_factory(engine)

    try:
        with factory() as session:
            try:
                crud.get_or_create_sample(
                    session,
                    sha256=_sample_sha256("9"),
                    file_size=1024,
                    architecture="PE32",
                )
                # Force an integrity failure after inserting the new Sample.
                crud.create_analysis(
                    session,
                    sample_id=999999,  # non-existent FK
                    filename="broken.exe",
                    headers={},
                    sections=[],
                    imports=[],
                    feature_vector={},
                    feature_schema_version="pe-v1",
                    image_png=None,
                    duration_ms=1.0,
                )
                session.commit()
            except IntegrityError:
                session.rollback()

        with factory() as fresh_session:
            samples = fresh_session.scalars(select(Sample)).all()
            analyses = fresh_session.scalars(select(Analysis)).all()
            assert samples == []
            assert analyses == []
    finally:
        engine.dispose()


def test_existing_sample_preserved_when_subsequent_analysis_fails(
    temp_db_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sqlalchemy import select

    from backend.database import crud
    from backend.database.connection import init_db
    from backend.modules.pipeline import run_analysis_pipeline
    from tests.pe_fixtures import build_synthetic_pe

    pe_bytes = build_synthetic_pe()
    engine = create_db_engine(temp_db_path)
    init_db(engine)
    factory = create_session_factory(engine)

    try:
        with factory() as session_1:
            ok_res = run_analysis_pipeline(session_1, raw_bytes=pe_bytes, filename="ok.exe")
            assert ok_res.duplicate is False

        # Force an IntegrityError inside the DB transaction after get_or_create_sample
        # has reused the existing Sample.
        def _failing_create_analysis(*_args: object, **_kwargs: object) -> Analysis:
            raise IntegrityError("simulated analysis constraint failure", params=None, orig=Exception())

        monkeypatch.setattr(crud, "create_analysis", _failing_create_analysis)

        with factory() as session_2, pytest.raises(IntegrityError):
            run_analysis_pipeline(
                session_2,
                raw_bytes=pe_bytes,
                filename="fail_in_tx.exe",
            )

        with factory() as fresh_session:
            samples = fresh_session.scalars(select(Sample)).all()
            analyses = fresh_session.scalars(select(Analysis)).all()
            assert len(samples) == 1
            assert len(analyses) == 1
            assert analyses[0].filename == "ok.exe"
    finally:
        engine.dispose()


def test_concurrent_duplicate_submissions_reuse_sample_safely(
    temp_db_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import threading
    from concurrent.futures import ThreadPoolExecutor

    from sqlalchemy import select

    from backend.database import crud
    from backend.database.connection import init_db
    from backend.modules.pipeline import run_analysis_pipeline
    from tests.pe_fixtures import build_synthetic_pe

    pe_bytes = build_synthetic_pe()
    engine = create_db_engine(temp_db_path)
    init_db(engine)
    factory = create_session_factory(engine)

    barrier = threading.Barrier(2, timeout=5.0)
    orig_get_or_create = crud.get_or_create_sample

    def _synchronized_get_or_create(
        session: Session, **kwargs: object
    ) -> tuple[Sample, bool]:
        barrier.wait()
        return orig_get_or_create(session, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(crud, "get_or_create_sample", _synchronized_get_or_create)

    def _worker(name: str) -> tuple[int, bool]:
        with factory() as session:
            res = run_analysis_pipeline(session, raw_bytes=pe_bytes, filename=name)
            return res.sample.id, res.duplicate

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_worker, "c1.exe")
            f2 = pool.submit(_worker, "c2.exe")
            (s1, dup1), (s2, dup2) = f1.result(), f2.result()

        assert s1 == s2
        assert {dup1, dup2} == {False, True}
        with factory() as fresh_session:
            assert len(fresh_session.scalars(select(Sample)).all()) == 1
            assert len(fresh_session.scalars(select(Analysis)).all()) == 2
    finally:
        engine.dispose()
