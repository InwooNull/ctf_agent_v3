"""Practice problem queue (SQLite). Collectors add; the supervisor takes.

Status flow: new -> running -> solved | failed | refused | error
failed/error may be re-queued (retry) only when something changed (new cards / tools),
capped by max_attempts — never an endless loop on the same challenge.
"""
import json
import sqlite3
import time

ACTIVE = ("new", "retry")


class ProblemQueue:
    def __init__(self, path, max_attempts=3):
        self.db = sqlite3.connect(str(path))
        self.max_attempts = max_attempts
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS problems ("
            "id TEXT PRIMARY KEY, source TEXT, category TEXT, path TEXT, flag_format TEXT,"
            "target TEXT, meta TEXT, status TEXT DEFAULT 'new', attempts INTEGER DEFAULT 0,"
            "last_note TEXT, added REAL, updated REAL)")
        self.db.commit()

    def add(self, pid, source, category, path, flag_format="", target="", meta=None, now=None):
        now = time.time() if now is None else now
        cur = self.db.execute(
            "INSERT OR IGNORE INTO problems (id, source, category, path, flag_format, target, meta,"
            " added, updated) VALUES (?,?,?,?,?,?,?,?,?)",
            (pid, source, category, path, flag_format, target, json.dumps(meta or {}), now, now))
        self.db.commit()
        return cur.rowcount == 1

    def next(self, exclude_categories=()):
        q = ("SELECT id, source, category, path, flag_format, target, meta, attempts FROM problems "
             "WHERE status IN (?, ?) AND attempts < ?")
        args = [*ACTIVE, self.max_attempts]
        if exclude_categories:
            q += " AND category NOT IN (%s)" % ",".join("?" * len(exclude_categories))
            args += list(exclude_categories)
        q += " ORDER BY attempts ASC, added ASC LIMIT 1"
        row = self.db.execute(q, args).fetchone()
        if not row:
            return None
        keys = ("id", "source", "category", "path", "flag_format", "target", "meta", "attempts")
        p = dict(zip(keys, row))
        p["meta"] = json.loads(p["meta"] or "{}")
        return p

    def mark(self, pid, status, note="", count_attempt=False, now=None):
        now = time.time() if now is None else now
        self.db.execute(
            "UPDATE problems SET status=?, last_note=?, updated=?, attempts=attempts+? WHERE id=?",
            (status, note[:500], now, 1 if count_attempt else 0, pid))
        self.db.commit()

    def reset_running(self):
        """On startup, release challenges left 'running' by a killed process back to retry."""
        n = self.db.execute("UPDATE problems SET status='retry' WHERE status='running'").rowcount
        self.db.commit()
        return n

    def requeue_failed(self, category=None):
        """Called when knowledge/tools changed: give failed problems another (capped) try."""
        q = "UPDATE problems SET status='retry' WHERE status IN ('failed','error') AND attempts < ?"
        args = [self.max_attempts]
        if category:
            q += " AND category=?"
            args.append(category)
        n = self.db.execute(q, args).rowcount
        self.db.commit()
        return n

    def active_count(self, exclude_categories=()):
        """Problems still solvable: status in (new, retry) with attempts under the cap.
        This is what the loop can still pick up — the signal for auto-replenish."""
        q = ("SELECT count(*) FROM problems WHERE status IN (?, ?) AND attempts < ?")
        args = [*ACTIVE, self.max_attempts]
        if exclude_categories:
            q += " AND category NOT IN (%s)" % ",".join("?" * len(exclude_categories))
            args += list(exclude_categories)
        return self.db.execute(q, args).fetchone()[0]

    def known_ids(self, prefix=""):
        """Every challenge id already seen (any status) — so a collector skips re-adding."""
        if prefix:
            rows = self.db.execute("SELECT id FROM problems WHERE id LIKE ?", (prefix + "%",)).fetchall()
        else:
            rows = self.db.execute("SELECT id FROM problems").fetchall()
        return {r[0] for r in rows}

    def counts(self):
        return dict(self.db.execute("SELECT status, count(*) FROM problems GROUP BY status").fetchall())
