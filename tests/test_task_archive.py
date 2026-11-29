# -*- coding: utf-8 -*-
"""Архив задач: обратимое скрытие завершённых задач из основного потока.

Запрос владельца 28.11: список задач в панели — единый поток, где завершённые
задачи давят живую работу. Удаление (DELETE /api/tasks/{id}) безвозвратно
теряет задание/вердикт/ошибку. Архив — middle ground: archived_at ставится
массово одной кнопкой, из вида по умолчанию задачи исчезают, данные остаются
в БД, возврат — тем же эндпоинтом.
"""
import asyncio

import httpx

from promptpilot import db
from promptpilot.api import app
from promptpilot.models import TaskCreate


def client():
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
        base_url="http://127.0.0.1:8420")


def get(path):
    async def send():
        async with client() as c:
            return await c.get(path)
    return asyncio.run(send())


def post(path, body):
    async def send():
        async with client() as c:
            return await c.post(path, json=body)
    return asyncio.run(send())


def make_task(title, status="completed", workflow_id=None):
    task = db.create_task(TaskCreate(prompt=title, provider="echo",
                                     workflow_id=workflow_id))
    transitions = {
        "completed": lambda tid: db.mark_completed(tid, "ok", verdict="ГОТОВО"),
        "failed": lambda tid: db.mark_failed(tid, "boom"),
        "cancelled": lambda tid: db.mark_cancelled(tid),
    }
    assert status in transitions, f"тест знает только {list(transitions)}"
    transitions[status](task.id)
    return db.get_task(task.id)


def test_completed_tasks_hidden_by_default_until_archived(isolated_db):
    done = make_task("done task")
    # pending-задача создаётся напрямую (не проходит терминальные переходы):
    live = db.create_task(TaskCreate(prompt="pending task", provider="echo"))

    listed = {t.id for t in db.list_tasks(archived=False)}
    assert done.id in listed and live.id in listed

    updated = db.set_tasks_archived([done.id], archived=True)
    assert updated == 1

    visible = {t.id for t in db.list_tasks(archived=False)}
    assert done.id not in visible, "архивная задача уходит из вида по умолчанию"
    assert live.id in visible
    archived = {t.id for t in db.list_tasks(archived=True)}
    assert done.id in archived
    assert db.get_task(done.id).archived_at is not None


def test_bulk_archive_touches_only_terminal_statuses(isolated_db):
    done = make_task("done", status="completed")
    failed = make_task("failed", status="failed")
    cancelled = make_task("cancelled", status="cancelled")
    running = db.create_task(TaskCreate(prompt="running", provider="echo"))
    with db._connect() as c:
        c.execute("UPDATE tasks SET status='running', started_at=? WHERE id=?",
                  (db._now(), running.id))
    pending = db.create_task(TaskCreate(prompt="pending", provider="echo"))

    updated = db.set_tasks_archived(statuses=["completed", "failed", "cancelled"])
    assert updated == 3

    archived = {t.id for t in db.list_tasks(archived=True)}
    assert {done.id, failed.id, cancelled.id} == archived
    untouched = {t.id for t in db.list_tasks(archived=False)}
    assert running.id in untouched and pending.id in untouched, \
        "живые задачи физически не могут попасть в архив"


def test_unarchive_by_ids_restores_the_flow(isolated_db):
    done = make_task("done")
    db.set_tasks_archived([done.id], archived=True)
    assert db.get_task(done.id).archived_at is not None

    updated = db.set_tasks_archived([done.id], archived=False)
    assert updated == 1
    assert db.get_task(done.id).archived_at is None
    assert done.id in {t.id for t in db.list_tasks(archived=False)}


def test_api_archive_endpoint_validates_selectors(isolated_db):
    make_task("done")
    # ни одного селектора — отказ
    resp = post("/api/tasks/archive", {"archived": True})
    assert resp.status_code == 400
    # нетерминальный статус в селекторе — отказ
    resp = post("/api/tasks/archive",
                {"archived": True, "statuses": ["running"]})
    assert resp.status_code == 400


def test_api_archive_and_list_flow(isolated_db):
    done = make_task("done")
    make_task("failed", status="failed")

    resp = post("/api/tasks/archive",
                {"archived": True, "statuses": ["completed", "failed",
                                                "cancelled"]})
    assert resp.status_code == 200
    assert resp.json()["updated"] == 2

    default_view = get("/api/tasks").json()
    assert default_view == [], "вид по умолчанию чист от архива"

    archive_view = get("/api/tasks?archived=true").json()
    assert {t["id"] for t in archive_view} == {done.id, done.id + 1}

    resp = post("/api/tasks/archive",
                {"archived": False, "task_ids": [done.id]})
    assert resp.status_code == 200
    assert len(get("/api/tasks").json()) == 1


def test_list_tasks_without_filter_keeps_internal_callers_unchanged(isolated_db):
    done = make_task("done")
    db.set_tasks_archived([done.id], archived=True)
    all_tasks = db.list_tasks()
    assert done.id in {t.id for t in all_tasks}, \
        "без фильтра (диспетчер/бот) архивная задача по-прежнему видна"
