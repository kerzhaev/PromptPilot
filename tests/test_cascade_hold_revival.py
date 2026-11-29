"""Каскад-H: восстановление стойки решения, погашенной резюмом человека.

Инцидент 29.11.2026 (раунд 13 prm-v2-personal-crm): ревьюер вернул отчёт с
парой AUDIT_* не в конце (плюс битый JSON находок), каскад записал стойку
cascade.invalid_review_output (awaiting_human). Гипервизор возобновил миссию
human-input'ом с resume:true, не записав вердикт: миссия ушла в queued, а
record_review возможен только из awaiting_human — раунд завис навсегда
(каскад молча пропускал обработанный ран по маркеру U20). Фикс: если
ПОСЛЕДНЕЕ каскад-событие завершённого ревью-рана — стойка решения
(invalid_review_output / human_required) и статус уже не awaiting_human,
каскад восстанавливает стойку тем же маркером.
"""
from datetime import datetime, timezone
from types import SimpleNamespace

from promptpilot.models import WorkflowInDB, WorkflowStatus
from tools.addons.cascade_review import controller as C


def _workflow(status):
    return WorkflowInDB(
        id="wf_hold",
        slug="hold-revival",
        objective="проверка восстановления стойки",
        repository_path=".",
        candidate_branch="main",
        status=status,
        current_round=13,
        state_version=5,
        config={},
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )


_SEQ = iter(range(1, 10 ** 6))


def _hold_event(event_type):
    return SimpleNamespace(
        seq=next(_SEQ),
        event_type=event_type,
        run_id=None,
        payload={"run_id": "run_x", "reason": "Ревьюер не вернул валидные AUDIT_FINDINGS_JSON/AUDIT_VERDICT."},
    )


def _env(monkeypatch, tmp_path, *, status, events, reviewer_id="run_x"):
    wf = _workflow(status)
    logs = []
    ctl = C.CascadeController(
        state_path=tmp_path / "state.json", log_path=tmp_path / "cascade.log",
        logger=logs.append,
    )
    monkeypatch.setattr(ctl, "_completed_reviewer", lambda _wf: SimpleNamespace(id=reviewer_id, attempt_no=1))
    monkeypatch.setattr(ctl, "_events", lambda _wf_id: events)
    holds = []

    def fake_hold(workflow, **kwargs):
        holds.append(kwargs)
        return workflow

    monkeypatch.setattr(ctl, "_hold_for_human", fake_hold)
    return SimpleNamespace(ctl=ctl, wf=wf, holds=holds, logs=logs)


STATE = {"slot": 0, "attempts": {}, "last_run_id": None}
STEPS = [{"provider": "qwen-review", "slot": 1}]
CHAIN = {}


def test_hold_revived_after_human_resume(monkeypatch, tmp_path):
    env = _env(monkeypatch, tmp_path, status=WorkflowStatus.QUEUED,
               events=[_hold_event("cascade.invalid_review_output")])
    out = env.ctl._revive_decision_hold(env.wf, STATE, STEPS)
    assert len(env.holds) == 1
    assert env.holds[0]["event_type"] == "cascade.invalid_review_output"
    assert env.holds[0]["run_id"] == "run_x"
    assert out is env.wf


def test_human_required_hold_revived_too(monkeypatch, tmp_path):
    env = _env(monkeypatch, tmp_path, status=WorkflowStatus.QUEUED,
               events=[_hold_event("cascade.human_required")])
    env.ctl._revive_decision_hold(env.wf, STATE, STEPS)
    assert len(env.holds) == 1
    assert env.holds[0]["event_type"] == "cascade.human_required"


def test_live_awaiting_human_not_retouched(monkeypatch, tmp_path):
    env = _env(monkeypatch, tmp_path, status=WorkflowStatus.AWAITING_HUMAN,
               events=[_hold_event("cascade.invalid_review_output")])
    env.ctl._revive_decision_hold(env.wf, STATE, STEPS)
    assert env.holds == []


def test_hold_plus_processed_marker_revives(monkeypatch, tmp_path):
    # Реальная форма застрявшего рана (инцидент 29.11): _hold_for_human пишет
    # стойку и следом маркер review_processed — пары достаточно для ревайва.
    env = _env(monkeypatch, tmp_path, status=WorkflowStatus.QUEUED,
               events=[_hold_event("cascade.invalid_review_output"),
                       SimpleNamespace(seq=next(_SEQ), event_type="cascade.review_processed",
                                       run_id="run_x", payload={"run_id": "run_x"})])
    env.ctl._revive_decision_hold(env.wf, STATE, STEPS)
    assert len(env.holds) == 1


def test_recorded_revision_blocks_revival(monkeypatch, tmp_path):
    # Решение записано (ревизия запрошена) — возобновлять стойку нельзя.
    env = _env(monkeypatch, tmp_path, status=WorkflowStatus.QUEUED,
               events=[_hold_event("cascade.invalid_review_output"),
                       SimpleNamespace(seq=next(_SEQ), event_type="cascade.review_processed",
                                       run_id="run_x", payload={"run_id": "run_x"}),
                       SimpleNamespace(seq=next(_SEQ), event_type="cascade.revision_requested",
                                       run_id="run_x", payload={"run_id": "run_x"})])
    env.ctl._revive_decision_hold(env.wf, STATE, STEPS)
    assert env.holds == []


def test_slot_passed_blocks_revival(monkeypatch, tmp_path):
    env = _env(monkeypatch, tmp_path, status=WorkflowStatus.QUEUED,
               events=[SimpleNamespace(seq=next(_SEQ), event_type="cascade.review_processed",
                                       run_id="run_x", payload={"run_id": "run_x"}),
                       SimpleNamespace(seq=next(_SEQ), event_type="cascade.slot_passed",
                                       run_id="run_x", payload={"run_id": "run_x"})])
    env.ctl._revive_decision_hold(env.wf, STATE, STEPS)
    assert env.holds == []


def test_queued_route_revives_hold(monkeypatch, tmp_path):
    """Каскад-H, маршрут QUEUED: миссия после человеческого резюма стоит
    queued, стойка решения не записана — каскад возвращает awaiting_human."""
    from promptpilot import db as core_db

    wf = _workflow(WorkflowStatus.QUEUED)
    wf.config = {
        "review_chain": {"enabled": True, "steps": [{"provider": "qwen-review"}]},
        "automation": {"auto_dispatch_reviewer": False, "auto_apply_review": False,
                       "auto_resume_revision": False},
    }
    logs = []
    ctl = C.CascadeController(
        state_path=tmp_path / "state.json", log_path=tmp_path / "cascade.log",
        logger=logs.append,
    )
    monkeypatch.setattr(core_db, "get_workflow", lambda _id: wf, raising=False)
    monkeypatch.setattr(C, "db", SimpleNamespace(**{
        **{k: getattr(core_db, k) for k in ()},
        "get_workflow": lambda _id: wf,
        "list_workflows": lambda **kw: [wf],
        "list_workflow_events": lambda _id, **kw: [],
        "list_workflow_rounds": lambda _id: [],
        "list_workflow_runs": lambda _id: [],
        "list_workflow_findings": lambda _id: [],
    }), raising=False)
    monkeypatch.setattr(C, "workflows", SimpleNamespace(
        sync_all_tasks=lambda _id: None,
        parse_reviewer_report=lambda _r: None,
        human_input=lambda *a, **k: wf,
        advance_workflow=lambda *a, **k: wf,
    ), raising=False)
    holds = []

    def fake_hold(workflow, **kwargs):
        holds.append(kwargs)
        return workflow

    monkeypatch.setattr(ctl, "_completed_reviewer", lambda _wf: SimpleNamespace(id="run_x", attempt_no=1))
    monkeypatch.setattr(ctl, "_events", lambda _wf_id: [_hold_event("cascade.invalid_review_output")])
    monkeypatch.setattr(ctl, "_hold_for_human", fake_hold)
    monkeypatch.setattr(ctl, "_maybe_debt_sweep", lambda _wf, _c: None)
    monkeypatch.setattr(ctl, "_maybe_debt_review", lambda _wf, _c: None)

    out = ctl.process_workflow(wf.id)
    assert len(holds) == 1
    assert holds[0]["event_type"] == "cascade.invalid_review_output"
    assert out is wf


def test_revision_required_resumes_without_parsable_report(monkeypatch, tmp_path):
    """Каскад-H: решение записано ядром (review.revision_required), сырой
    отчёт ревьюера непарсится — ревизия всё равно возобновляется."""
    wf = _workflow(WorkflowStatus.REVISION_REQUIRED)
    wf.config = {
        "review_chain": {"enabled": True, "steps": [{"provider": "qwen-review"}]},
        "automation": {"auto_dispatch_reviewer": False, "auto_apply_review": False,
                       "auto_resume_revision": False},
    }
    round_row = SimpleNamespace(round_no=13, id="round_r13")
    logs = []
    ctl = C.CascadeController(
        state_path=tmp_path / "state.json", log_path=tmp_path / "cascade.log",
        logger=logs.append,
    )
    monkeypatch.setattr(C, "db", SimpleNamespace(
        get_workflow=lambda _id: wf,
        list_workflows=lambda **kw: [wf],
        list_workflow_events=lambda _id, **kw: [SimpleNamespace(
            seq=1, event_type="review.revision_required", run_id=None,
            round_id="round_r13", payload={})],
        list_workflow_rounds=lambda _id: [round_row],
        list_workflow_runs=lambda _id: [],
        list_workflow_findings=lambda _id: [],
    ), raising=False)
    monkeypatch.setattr(C, "workflows", SimpleNamespace(
        sync_all_tasks=lambda _id: None,
        parse_reviewer_report=lambda _r: None,
        human_input=lambda *a, **k: wf,
        advance_workflow=lambda *a, **k: wf,
    ), raising=False)
    reviewer = SimpleNamespace(id="run_x", attempt_no=1, output={"result": "битый отчёт без машинных строк"})
    monkeypatch.setattr(ctl, "_completed_reviewer", lambda _wf: reviewer)
    resumes, markers = [], []

    monkeypatch.setattr(ctl, "_resolve_fixer", lambda _slot, _c, _w: "qwen-review")
    monkeypatch.setattr(ctl, "_append_marker", lambda *_a, **k: markers.append(k))
    monkeypatch.setattr(ctl, "_resume_recorded_revision",
                        lambda workflow, **k: resumes.append(k) or workflow)
    monkeypatch.setattr(ctl, "_maybe_debt_sweep", lambda _wf, _c: None)
    monkeypatch.setattr(ctl, "_maybe_debt_review", lambda _wf, _c: None)

    out = ctl.process_workflow(wf.id)
    assert len(resumes) == 1, resumes
    assert resumes[0]["fixer"] == "qwen-review"
    assert out is wf
