from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
import sqlite3
from uuid import uuid4

from workflow import Principal, Report, now


class Unavailable(Exception):
    """An identifier is inaccessible or does not exist."""


class StaleDraft(Exception):
    """The draft changed before this operation completed."""


@dataclass(frozen=True)
class Draft:
    id: str
    revision: int
    report: Report


@dataclass(frozen=True)
class Case:
    id: str
    status: str
    queue: str


class Store:
    def __init__(self, path: Path):
        self.path = path
        with self.connection() as db:
            db.execute("PRAGMA journal_mode = WAL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS sessions (
                    id TEXT PRIMARY KEY, tenant TEXT NOT NULL, subject TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS drafts (
                    id TEXT PRIMARY KEY, session TEXT NOT NULL UNIQUE,
                    revision INTEGER NOT NULL, report TEXT NOT NULL,
                    FOREIGN KEY(session) REFERENCES sessions(id)
                );
                CREATE TABLE IF NOT EXISTS cases (
                    id TEXT PRIMARY KEY, draft_id TEXT NOT NULL, revision INTEGER NOT NULL,
                    tenant TEXT NOT NULL, subject TEXT NOT NULL,
                    category TEXT NOT NULL, report TEXT NOT NULL,
                    status TEXT NOT NULL, queue TEXT NOT NULL, created_at TEXT NOT NULL,
                    session_id TEXT NOT NULL REFERENCES sessions(id),
                    UNIQUE(draft_id, revision)
                );
                CREATE INDEX IF NOT EXISTS case_owner_category
                    ON cases(tenant, subject, category, created_at);
            """)

    @contextmanager
    def connection(self, *, write=False):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA foreign_keys = ON")
            with db:
                if write:
                    db.execute("BEGIN IMMEDIATE")
                yield db
        finally:
            db.close()

    @staticmethod
    def require_session(db, session: str, principal: Principal):
        row = db.execute(
            "SELECT 1 FROM sessions WHERE id=? AND tenant=? AND subject=?",
            (session, principal.tenant, principal.subject),
        ).fetchone()
        if not row:
            raise Unavailable

    def session(self, session: str | None, principal: Principal) -> str:
        with self.connection(write=session is None) as db:
            if session is not None:
                self.require_session(db, session, principal)
                return session
            session = str(uuid4())
            db.execute("INSERT INTO sessions VALUES (?, ?, ?)", (session, principal.tenant, principal.subject))
            return session

    def active_draft(self, session: str, principal: Principal) -> Draft | None:
        with self.connection() as db:
            self.require_session(db, session, principal)
            row = db.execute("""
                SELECT id, revision, report FROM drafts
                WHERE session=? AND NOT EXISTS (
                    SELECT 1 FROM cases WHERE draft_id=drafts.id AND revision=drafts.revision
                )
            """, (session,)).fetchone()
            return Draft(row["id"], row["revision"], Report.model_validate_json(row["report"])) if row else None

    def save_draft(self, session: str, principal: Principal, report: Report, previous: Draft | None) -> Draft:
        with self.connection(write=True) as db:
            self.require_session(db, session, principal)
            current = db.execute("""
                SELECT id, revision, EXISTS (
                    SELECT 1 FROM cases WHERE draft_id=drafts.id AND revision=drafts.revision
                ) AS submitted FROM drafts WHERE session=?
            """, (session,)).fetchone()
            if previous:
                if not current or current["submitted"] or (current["id"], current["revision"]) != (previous.id, previous.revision):
                    raise StaleDraft
                draft = Draft(previous.id, previous.revision + 1, report)
                db.execute("UPDATE drafts SET revision=?, report=? WHERE id=?",
                           (draft.revision, report.model_dump_json(), draft.id))
            else:
                if current and not current["submitted"]:
                    raise StaleDraft
                if current:
                    db.execute("DELETE FROM drafts WHERE session=?", (session,))
                draft = Draft(str(uuid4()), 1, report)
                db.execute("INSERT INTO drafts VALUES (?, ?, ?, ?)",
                           (draft.id, session, draft.revision, report.model_dump_json()))
            return draft

    def submit(self, session: str, principal: Principal, draft_id: str, revision: int) -> Case:
        with self.connection(write=True) as db:
            self.require_session(db, session, principal)
            existing = db.execute("""
                SELECT id, status, queue FROM cases
                WHERE draft_id=? AND revision=? AND tenant=? AND subject=? AND session_id=?
            """, (draft_id, revision, principal.tenant, principal.subject, session)).fetchone()
            if existing:
                return Case(**dict(existing))
            draft = db.execute("SELECT revision, report FROM drafts WHERE id=? AND session=?",
                               (draft_id, session)).fetchone()
            if not draft:
                raise Unavailable
            if draft["revision"] != revision:
                raise StaleDraft
            report = Report.model_validate_json(draft["report"])
            case = Case(f"SEC-{uuid4().hex[:12].upper()}", "queued", "urgent" if report.severity == "urgent" else "standard")
            db.execute("""
                INSERT INTO cases (
                    id, draft_id, revision, tenant, subject, category, report,
                    status, queue, created_at, session_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (case.id, draft_id, revision, principal.tenant, principal.subject, report.category,
                  draft["report"], case.status, case.queue, now(), session))
            return case

    def get_case(self, principal: Principal, case_id: str) -> Case:
        with self.connection() as db:
            row = db.execute("SELECT id, status, queue FROM cases WHERE id=? AND tenant=? AND subject=?",
                             (case_id, principal.tenant, principal.subject)).fetchone()
            if not row:
                raise Unavailable
            return Case(**dict(row))

    def possible_duplicate(self, principal: Principal, report: Report) -> Case | None:
        with self.connection() as db:
            row = db.execute("""
                SELECT id, status, queue FROM cases
                WHERE tenant=? AND subject=? AND category=? AND status IN ('queued', 'in_review')
                ORDER BY created_at DESC, rowid DESC LIMIT 1
            """, (principal.tenant, principal.subject, report.category)).fetchone()
            return Case(**dict(row)) if row else None
