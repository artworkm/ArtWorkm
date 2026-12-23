import os

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import (
    Session,
    sessionmaker,
    declarative_base
)
from dotenv import load_dotenv
from .security import sign_org_context
load_dotenv()


def prepare_database_url(url: str) -> str:
    """Prepare a database URL for SQLAlchemy."""
    if url.startswith("postgresql://"):
        return url.replace(
            "postgresql://",
            "postgresql+psycopg2://",
            1
        )

    return url


# Owner connection.
DATABASE_URL = prepare_database_url(
    os.environ["DATABASE_URL"]
)

# Restricted application connection.
# Do not fall back to the owner database credentials.
APP_DATABASE_URL = prepare_database_url(
    os.environ["APP_DATABASE_URL"]
)


def create_database_engine(url: str):
    """Create a SQLAlchemy engine with appropriate settings."""
    if url.startswith("sqlite"):
        return create_engine(
            url,
            connect_args={"check_same_thread": False}
        )

    return create_engine(
        url,
        pool_pre_ping=True
    )


# Owner engine: schema creation and trusted administration.
engine = create_database_engine(DATABASE_URL)

# Restricted engine: normal application operations.
app_engine = create_database_engine(APP_DATABASE_URL)


# Normal application sessions.
SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=app_engine
)

# Trusted administrative sessions.
AdminSessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine
)


Base = declarative_base()


@event.listens_for(Session, "after_begin")
def apply_organization_context(
    session,
    transaction,
    connection
):
    """
    Apply the organization ID and its HMAC signature
    whenever a PostgreSQL transaction begins.
    """
    org_id = session.info.get("org_id")

    if org_id is None:
        return

    if connection.dialect.name != "postgresql":
        return

    signature = sign_org_context(org_id)

    connection.execute(
        text("""
            SELECT
                set_config('app.current_org', :org_id, true),
                set_config(
                    'app.current_org_signature',
                    :signature,
                    true
                )
        """),
        {
            "org_id": str(org_id),
            "signature": signature
        }
    )


def set_org_context(db: Session, org_id: int):
    """
    Assign one organization to an application session.

    The context is applied automatically to every new
    PostgreSQL transaction through the after_begin event.
    """
    org_id = int(org_id)

    if org_id <= 0:
        raise ValueError("Organization ID must be positive.")

    existing_org_id = db.info.get("org_id")

    if existing_org_id is not None:
        if existing_org_id != org_id:
            raise ValueError(
                "A database session cannot switch organizations."
            )

        return

    db.info["org_id"] = org_id


    # If a transaction already exists, apply both
    # the organization ID and its signature now.
    if (
        db.in_transaction()
        and db.get_bind().dialect.name == "postgresql"
    ):
        signature = sign_org_context(org_id)

        db.execute(
            text("""
                SELECT
                    set_config('app.current_org', :org_id, true),
                    set_config(
                        'app.current_org_signature',
                        :signature,
                        true
                    )
            """),
            {
                "org_id": str(org_id),
                "signature": signature
            }
        )





def get_db():
    db = SessionLocal()

    try:
        yield db
    finally:
        db.close()
