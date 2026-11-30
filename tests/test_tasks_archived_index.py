"""Индекс по tasks.archived_at (инцидент 30.11.2026).

Без него «панель по умолчанию» (неархивные задачи) сканировала всю таблицу
задач и делала LEFT JOIN на task_series по каждой строке; под нагрузкой
GET /api/tasks?archived=false не укладывался в таймаут, хотя сама база
отвечала за миллисекунды.
"""
import sqlite3

from promptpilot import db


def _indexes(conn):
    return {row[0] for row in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='tasks'")}


def test_the_archive_filter_has_an_index(isolated_db):
    conn = sqlite3.connect(isolated_db.DB_PATH)
    try:
        assert "idx_tasks_archived_at" in _indexes(conn)
    finally:
        conn.close()


def test_the_index_is_used_by_the_panel_query(isolated_db):
    """Планировщик должен идти по индексу, а не читать таблицу целиком."""
    conn = sqlite3.connect(isolated_db.DB_PATH)
    try:
        plan = conn.execute(
            "EXPLAIN QUERY PLAN SELECT tasks.* FROM tasks "
            "LEFT JOIN task_series ON task_series.id = tasks.series_id "
            "WHERE tasks.archived_at IS NULL ORDER BY tasks.created_at DESC LIMIT 2"
        ).fetchall()
    finally:
        conn.close()
    text = " ".join(str(row[-1]) for row in plan)
    assert "idx_tasks_archived_at" in text, text


def test_the_filter_still_returns_the_right_rows(isolated_db):
    from promptpilot.models import TaskCreate

    task = db.create_task(TaskCreate(prompt="живая", provider="echo"))
    # Архивируются завершённые задачи — доводим задачу до финала.
    db.mark_completed(task.id, "ok", verdict="ГОТОВО")
    db.set_tasks_archived([task.id], archived=True)
    rows = db.list_tasks(archived=False)
    assert all(r.archived_at is None for r in rows)
    assert task.id not in {r.id for r in rows}
    archived = db.list_tasks(archived=True)
    assert task.id in {r.id for r in archived}
