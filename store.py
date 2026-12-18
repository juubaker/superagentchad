"""Session store: SQLite, so separate processes (a Claude Code hook runs once per tool
call) and several agents can share one session, and so a dashboard can read it all.

Tables:
  sessions   one row per session: goal, agents seen, saved guard state
  events     every before/after check, with its verdict
  approvals  calls waiting for (or given) a human yes/no
"""

import json
import os
import sqlite3
import threading
import time
import uuid
from pathlib import Path

DEFAULT_DB = Path(os.environ.get("SUPERAGENTCHAD_DB", Path.home() / ".superagentchad" / "sessions.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY, goal TEXT NOT NULL DEFAULT '', agents TEXT NOT NULL DEFAULT '[]',
  created REAL NOT NULL, updated REAL NOT NULL, state TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, session TEXT NOT NULL, agent TEXT, ts REAL NOT NULL,
  phase TEXT NOT NULL, tool TEXT NOT NULL, args TEXT NOT NULL, action TEXT NOT NULL,
  verdict TEXT NOT NULL, approval_id TEXT);
CREATE INDEX IF NOT EXISTS events_session ON events(session, id);
CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY, session TEXT NOT NULL, agent TEXT, tool TEXT NOT NULL, args TEXT NOT NULL,
  reasons TEXT NOT NULL, status TEXT NOT NULL, created REAL NOT NULL, decided REAL, decided_by TEXT,
  used INTEGER NOT NULL DEFAULT 0);
"""


def args_key(args: dict) -> str:
    return json.dumps(args, sort_keys=True, default=str)


class Store:
    def __init__(self, path: str | os.PathLike | None = None):
        self.path = str(path or DEFAULT_DB)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.path, check_same_thread=False, timeout=10, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        if self.path != ":memory:":
            self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(SCHEMA)

    def _q(self, sql, params=()):
        with self._lock:
            return self._db.execute(sql, params)

    # ----- sessions -----
    def create_session(self, goal: str = "", session_id: str | None = None) -> str:
        sid = session_id or uuid.uuid4().hex[:12]
        now = time.time()
        self._q("INSERT OR IGNORE INTO sessions(id, goal, created, updated) VALUES (?,?,?,?)", (sid, goal, now, now))
        return sid

    def get_session(self, sid: str) -> dict | None:
        row = self._q("SELECT * FROM sessions WHERE id=?", (sid,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["agents"], d["state"] = json.loads(d["agents"]), json.loads(d["state"])
        return d

    def set_goal(self, sid: str, goal: str):
        self._q("UPDATE sessions SET goal=?, updated=? WHERE id=?", (goal, time.time(), sid))

    def save_state(self, sid: str, state: dict, agent: str | None = None):
        with self._lock:
            row = self._q("SELECT agents FROM sessions WHERE id=?", (sid,)).fetchone()
            agents = json.loads(row["agents"]) if row else []
            if agent and agent not in agents:
                agents.append(agent)
            self._q("UPDATE sessions SET state=?, agents=?, updated=? WHERE id=?",
                    (json.dumps(state, default=str), json.dumps(agents), time.time(), sid))

    def list_sessions(self) -> list[dict]:
        return [dict(r) for r in self._q("SELECT id, goal, agents, created, updated FROM sessions ORDER BY updated DESC")]

    # ----- events -----
    def add_event(self, sid, agent, phase, tool, args, action, verdict: dict, approval_id=None) -> int:
        cur = self._q("INSERT INTO events(session, agent, ts, phase, tool, args, action, verdict, approval_id) "
                      "VALUES (?,?,?,?,?,?,?,?,?)",
                      (sid, agent, time.time(), phase, tool, json.dumps(args, default=str), action,
                       json.dumps(verdict, default=str), approval_id))
        return cur.lastrowid

    def events(self, sid: str | None = None, after_id: int = 0, limit: int = 500) -> list[dict]:
        sql, params = "SELECT * FROM events WHERE id>?", [after_id]
        if sid:
            sql += " AND session=?"
            params.append(sid)
        rows = self._q(sql + " ORDER BY id LIMIT ?", (*params, limit)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["args"], d["verdict"] = json.loads(d["args"]), json.loads(d["verdict"])
            out.append(d)
        return out

    # ----- approvals -----
    def request_approval(self, sid, agent, tool, args, reasons) -> str:
        """Reuse an open request for the same call instead of piling up duplicates."""
        key = args_key(args)
        row = self._q("SELECT id FROM approvals WHERE session=? AND tool=? AND args=? AND status='pending'",
                      (sid, tool, key)).fetchone()
        if row:
            return row["id"]
        aid = uuid.uuid4().hex[:10]
        self._q("INSERT INTO approvals(id, session, agent, tool, args, reasons, status, created) "
                "VALUES (?,?,?,?,?,?, 'pending', ?)", (aid, sid, agent, tool, key, json.dumps(reasons), time.time()))
        return aid

    def decide(self, aid: str, approve: bool, by: str = "human") -> bool:
        cur = self._q("UPDATE approvals SET status=?, decided=?, decided_by=? WHERE id=? AND status='pending'",
                      ("approved" if approve else "denied", time.time(), by, aid))
        return cur.rowcount == 1

    def approval(self, aid: str) -> dict | None:
        row = self._q("SELECT * FROM approvals WHERE id=?", (aid,)).fetchone()
        return dict(row) if row else None

    def take_approval(self, sid, tool, args) -> str | None:
        """An approved, unused approval for exactly this call: mark it used and return its id (one yes = one run)."""
        with self._lock:
            row = self._q("SELECT id FROM approvals WHERE session=? AND tool=? AND args=? AND status='approved' "
                          "AND used=0 ORDER BY decided LIMIT 1", (sid, tool, args_key(args))).fetchone()
            if not row:
                return None
            self._q("UPDATE approvals SET used=1 WHERE id=?", (row["id"],))
            return row["id"]

    def approvals(self, status: str | None = "pending") -> list[dict]:
        if status:
            rows = self._q("SELECT * FROM approvals WHERE status=? ORDER BY created", (status,))
        else:
            rows = self._q("SELECT * FROM approvals ORDER BY created")
        out = []
        for r in rows.fetchall():
            d = dict(r)
            d["args"], d["reasons"] = json.loads(d["args"]), json.loads(d["reasons"])
            out.append(d)
        return out
