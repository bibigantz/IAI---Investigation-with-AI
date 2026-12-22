import os
import sys
from contextlib import contextmanager
from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import URL
from sqlalchemy.orm import sessionmaker


def get_project_root() -> str:
    """Resolve the writable data root: supports PyInstaller frozen offline
    builds (where writable state lives next to the executable or in
    IAI_DATA_DIR) as well as normal source-tree execution."""
    env_dir = os.environ.get("IAI_DATA_DIR")
    if env_dir:
        return os.path.abspath(env_dir)
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


PROJECT_ROOT = get_project_root()
DB_PATH = os.path.join(PROJECT_ROOT, "iai.db")

engine = create_engine(
    URL.create("sqlite", database=DB_PATH),
    connect_args={"check_same_thread": False},
)


@event.listens_for(engine, "connect")
def _set_sqlite_pragmas(dbapi_connection, connection_record):
    """Flask request threads, the background pipeline thread and the
    retention scheduler all share this one SQLite file: WAL lets readers and
    a writer proceed concurrently, busy_timeout makes a contended write wait
    (up to 10s), and foreign_keys enforces referential integrity."""
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.execute("PRAGMA busy_timeout=10000;")
        cursor.execute("PRAGMA foreign_keys=ON;")
    finally:
        cursor.close()


SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def _migrate_schema():
    """Additive, idempotent SQLite migrations so existing iai.db files upgrade
    cleanly when new columns are added to models."""
    with engine.begin() as conn:
        cols = {
            row[1]
            for row in conn.execute(text("PRAGMA table_info(users)")).fetchall()
        }
        migrations = [
            ("approval_status", "ALTER TABLE users ADD COLUMN approval_status VARCHAR NOT NULL DEFAULT 'approved'"),
            ("session_version", "ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 1"),
            ("approved_by", "ALTER TABLE users ADD COLUMN approved_by VARCHAR"),
            ("approved_at", "ALTER TABLE users ADD COLUMN approved_at VARCHAR"),
            ("last_login_at", "ALTER TABLE users ADD COLUMN last_login_at VARCHAR"),
        ]
        for col_name, ddl in migrations:
            if col_name not in cols:
                conn.execute(text(ddl))

        llm_cols = {
            row[1]
            for row in conn.execute(text("PRAGMA table_info(llm_provider_config)")).fetchall()
        }
        if llm_cols and "verify_ssl" not in llm_cols:
            conn.execute(text("ALTER TABLE llm_provider_config ADD COLUMN verify_ssl BOOLEAN NOT NULL DEFAULT 1"))


def init_db():
    from . import models  # noqa: F401 -- register model classes on Base before create_all
    models.Base.metadata.create_all(bind=engine)
    _migrate_schema()
    _seed_defaults()


def _seed_defaults():
    """First-run seed: a single default admin account (must-change-password
    flagged) and a default local-Open-WebUI LLM provider config, so the app is
    usable immediately in a fully offline environment."""
    from datetime import datetime, timezone
    from werkzeug.security import generate_password_hash
    from . import models

    initial_password = os.environ.get("IAI_INITIAL_ADMIN_PASSWORD") or "changeme"
    now = datetime.now(timezone.utc).isoformat()
    with get_session() as session:
        if session.query(models.User).count() == 0:
            session.add(models.User(
                username="admin",
                password_hash=generate_password_hash(initial_password),
                role="admin",
                approval_status="approved",
                session_version=1,
                created_at=now,
                approved_by="system",
                approved_at=now,
                must_change_password=True,
            ))
        if session.get(models.LlmProviderConfig, 1) is None:
            session.add(models.LlmProviderConfig(id=1))


@contextmanager
def get_session():
    """Yield a SQLAlchemy session, committing on success and rolling back on
    error -- every route handler that touches the DB should go through this
    rather than holding a session open across a request."""
    session = SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
