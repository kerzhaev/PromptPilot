"""Каскад разбирает отчёт ревьюера так же, как ядро: по report_text.

Инциденты PP-IV2-12/16 (13–15.12.2026): Codex CLI дописывает в ``result``
служебный подвал (``--- Meta ---`` …) после строки ИТОГ. Ядро для решения
берёт ``report_text`` без подвала, а каскад парсил ``result`` и сам объявлял
валидный отчёт невалидным (cascade.invalid_review_output), после чего раунд
перезапускался с исполнителя.
"""
from datetime import datetime, timezone
from types import SimpleNamespace

from promptpilot.models import ReviewVerdict, WorkflowInDB, WorkflowStatus
from promptpilot.workflows import parse_reviewer_report
from tools.addons.cascade_review import controller as C

CLEAN = (
    "Проверил diff.\n"
    "AUDIT_FINDINGS_JSON: []\n"
    "AUDIT_VERDICT: PASS\n"
    "ИТОГ: ГОТОВО — сделано"
)
FOOTER = "\n\n--- Meta ---\nTokens: 14213192 in / 60345 out\nSession: 01a27797-abc"
STATE = {"slot": 0, "attempts": {}, "last_run_id": None}
STEPS = [{"provider": "qwen-review", "slot": 1}]


def _workflow():
    now = datetime.now(timezone.utc)
    return WorkflowInDB(
        id="wf_report_text",
        slug="report-text",
        objective="отчёт без служебного подвала",
        repository_path=".",
        candidate_branch="main",
        status=WorkflowStatus.REVIEWING,
        current_round=1,
        state_version=1,
        config={},
        created_at=now,
        updated_at=now,
    )


def _env(monkeypatch, tmp_path, output):
    ctl = C.CascadeController(
        state_path=tmp_path / "state.json", log_path=tmp_path / "cascade.log",
        logger=lambda _message: None,
    )
    reviewer = SimpleNamespace(id="run_report_text", attempt_no=1,
                               input_sha256=None, output=output)
    monkeypatch.setattr(ctl, "_completed_reviewer", lambda _wf: reviewer)
    monkeypatch.setattr(ctl, "_events", lambda _wf_id: [])
    applied, holds = [], []
    monkeypatch.setattr(
        ctl, "_apply_pass",
        lambda workflow, state, decision, chain: applied.append(decision) or workflow,
    )
    monkeypatch.setattr(
        ctl, "_hold_for_human",
        lambda workflow, **kwargs: holds.append(kwargs) or workflow,
    )
    return ctl, applied, holds


def test_footer_in_result_does_not_invalidate_review(monkeypatch, tmp_path):
    ctl, applied, holds = _env(
        monkeypatch, tmp_path,
        {"result": CLEAN + FOOTER, "report_text": CLEAN},
    )
    # Предусловие инцидента: сырой result с подвалом не разбирается.
    assert parse_reviewer_report(CLEAN + FOOTER) is None

    ctl._process_completed_review(_workflow(), dict(STATE), {}, STEPS)

    assert holds == []
    assert [decision.verdict for decision in applied] == [ReviewVerdict.PASS]


def test_result_is_used_when_report_text_is_absent(monkeypatch, tmp_path):
    ctl, applied, holds = _env(monkeypatch, tmp_path, {"result": CLEAN})

    ctl._process_completed_review(_workflow(), dict(STATE), {}, STEPS)

    assert holds == []
    assert [decision.verdict for decision in applied] == [ReviewVerdict.PASS]


def test_empty_report_text_holds_like_the_core(monkeypatch, tmp_path):
    """Ядро при наличии ключа report_text смотрит только на него."""
    ctl, applied, holds = _env(
        monkeypatch, tmp_path, {"result": CLEAN, "report_text": ""},
    )

    ctl._process_completed_review(_workflow(), dict(STATE), {}, STEPS)

    assert applied == []
    assert [hold["event_type"] for hold in holds] == ["cascade.invalid_review_output"]
