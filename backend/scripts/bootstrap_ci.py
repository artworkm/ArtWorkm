import os
import sys
from pathlib import Path

from dotenv import load_dotenv
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url


# --------------------------------------------------
# Project configuration
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parents[2]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

load_dotenv(PROJECT_ROOT / ".env")


# --------------------------------------------------
# Environment validation
# --------------------------------------------------

DATABASE_URL = os.environ["DATABASE_URL"]
APP_DATABASE_URL = os.environ["APP_DATABASE_URL"]

SECRET_KEY = os.environ["SECRET_KEY"]
RLS_CONTEXT_SECRET = os.environ["RLS_CONTEXT_SECRET"]

if not SECRET_KEY.strip():
    raise ValueError("SECRET_KEY must not be empty.")

if len(RLS_CONTEXT_SECRET) != 64:
    raise ValueError(
        "RLS_CONTEXT_SECRET must contain 64 characters."
    )

try:
    bytes.fromhex(RLS_CONTEXT_SECRET)
except ValueError as exc:
    raise ValueError(
        "RLS_CONTEXT_SECRET must be valid hexadecimal."
    ) from exc


print("CI bootstrap configuration validated.")

# --------------------------------------------------
# Database safety check
# --------------------------------------------------

owner_url = make_url(DATABASE_URL)
app_url = make_url(APP_DATABASE_URL)

if owner_url.database != "sentinelai_test":
    raise ValueError(
        "CI bootstrap only supports the sentinelai_test database."
    )

if app_url.database != "sentinelai_test":
    raise ValueError(
        "Application database URL must target sentinelai_test."
    )

print("Database safety checks passed.")


# --------------------------------------------------
# PostgreSQL connection
# --------------------------------------------------

if not app_url.username or not app_url.password:
    raise ValueError(
        "APP_DATABASE_URL must contain application credentials."
    )

if app_url.username != "sentinel_app":
    raise ValueError(
        "APP_DATABASE_URL must connect as sentinel_app."
    )

owner_database_url = owner_url.set(
    drivername="postgresql+psycopg2"
).render_as_string(hide_password=False)

bootstrap_engine = create_engine(
    owner_database_url,
    pool_pre_ping=True
)


# --------------------------------------------------
# PostgreSQL role setup
# --------------------------------------------------

def ensure_role(conn, role_name, login=False, password=None):
    """Create or update a PostgreSQL role safely."""

    preparer = conn.dialect.identifier_preparer
    quoted_role = preparer.quote(role_name)

    if login:
        if not password:
            raise ValueError(
                "A password is required for the application role."
            )

        quoted_password = conn.execute(
            text("SELECT quote_literal(:password)"),
            {"password": password}
        ).scalar_one()

        conn.execute(text(f"""
            DO $block$
            BEGIN
                IF NOT EXISTS (
                    SELECT 1
                    FROM pg_roles
                    WHERE rolname = '{role_name}'
                ) THEN
                    CREATE ROLE {quoted_role}
                        LOGIN
                        PASSWORD {quoted_password}
                        NOSUPERUSER
                        NOCREATEDB
                        NOCREATEROLE
                        NOINHERIT
                        NOBYPASSRLS;
                ELSE
                    ALTER ROLE {quoted_role}
                        LOGIN
                        PASSWORD {quoted_password}
                        NOSUPERUSER
                        NOCREATEDB
                        NOCREATEROLE
                        NOINHERIT
                        NOBYPASSRLS;
                END IF;
            END
            $block$;
        """))

    else:
        conn.execute(text(f"""
            DO $block$
            BEGIN
                IF NOT EXISTS (
                    SELECT 1
                    FROM pg_roles
                    WHERE rolname = '{role_name}'
                ) THEN
                    CREATE ROLE {quoted_role}
                        NOLOGIN
                        NOSUPERUSER
                        NOCREATEDB
                        NOCREATEROLE
                        NOINHERIT
                        NOBYPASSRLS;
                END IF;
            END
            $block$;
        """))


with bootstrap_engine.begin() as conn:
    ensure_role(
        conn,
        "sentinel_app",
        login=True,
        password=app_url.password
    )

    ensure_role(conn, "sentinel_auth_owner")
    ensure_role(conn, "sentinel_rls_owner")

    conn.execute(text("""
        GRANT CONNECT ON DATABASE sentinelai_test
        TO sentinel_app
    """))

print("PostgreSQL roles configured.")


# --------------------------------------------------
# Private RLS schema and signing-secret table
# --------------------------------------------------

with bootstrap_engine.begin() as conn:

    conn.execute(text("""
        CREATE SCHEMA IF NOT EXISTS app_private
        AUTHORIZATION sentinel_rls_owner
    """))

    conn.execute(text("""
        ALTER SCHEMA app_private
        OWNER TO sentinel_rls_owner
    """))

    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS app_private.rls_signing_secret (
            id SMALLINT PRIMARY KEY,
            secret_hex TEXT NOT NULL
        )
    """))

    conn.execute(text("""
        ALTER TABLE app_private.rls_signing_secret
        OWNER TO sentinel_rls_owner
    """))

    conn.execute(text("""
        REVOKE ALL ON SCHEMA app_private FROM PUBLIC
    """))

    conn.execute(text("""
        GRANT USAGE ON SCHEMA app_private
        TO sentinel_app, sentinel_auth_owner
    """))

    conn.execute(text("""
        GRANT SELECT ON app_private.rls_signing_secret
        TO sentinel_rls_owner
    """))

print("Private RLS schema and secret table configured.")

# --------------------------------------------------
# PostgreSQL extensions
# --------------------------------------------------

with bootstrap_engine.begin() as conn:
    conn.execute(text("""
        CREATE EXTENSION IF NOT EXISTS pgcrypto
        WITH SCHEMA public
    """))

print("PostgreSQL extensions configured.")

# --------------------------------------------------
# Application table creation
# --------------------------------------------------

from backend.app.database import Base
from backend.app import models

Base.metadata.create_all(bind=bootstrap_engine)

print(
    f"Application tables created or verified: "
    f"{len(Base.metadata.tables)} tables."
)


# --------------------------------------------------
# Security-definer functions
# --------------------------------------------------

FUNCTIONS = [
    """
    CREATE OR REPLACE FUNCTION app_private.lookup_api_key_org(
        p_key_hash text
    )
    RETURNS integer
    LANGUAGE sql
    STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog'
    AS $function$
        SELECT ak.org_id
        FROM public.api_keys AS ak
        WHERE ak.key_hash = p_key_hash
          AND ak.active = TRUE
        LIMIT 1;
    $function$
    """,
    """
    CREATE OR REPLACE FUNCTION app_private.lookup_automation_key_org(
        p_key_hash text
    )
    RETURNS integer
    LANGUAGE sql
    STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog'
    AS $function$
        SELECT ak.org_id
        FROM public.automation_keys AS ak
        WHERE ak.key_hash = p_key_hash
          AND ak.active = TRUE
        LIMIT 1;
    $function$
    """,
    """
    CREATE OR REPLACE FUNCTION app_private.lookup_user_for_login(
        p_email text
    )
    RETURNS TABLE(
        user_id integer,
        org_id integer,
        user_role text,
        password_hash text
    )
    LANGUAGE sql
    STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog'
    AS $function$
        SELECT
            u.id,
            u.org_id,
            u.role::TEXT,
            u.password_hash
        FROM public.users AS u
        WHERE u.email = p_email
        LIMIT 1;
    $function$
    """,
    """
    CREATE OR REPLACE FUNCTION app_private.register_organization_user(
        p_org_name text,
        p_org_api_key text,
        p_email text,
        p_password_hash text,
        p_api_key_hash text
    )
    RETURNS TABLE(
        result_status text,
        user_id integer,
        org_id integer,
        org_name text
    )
    LANGUAGE plpgsql
    SECURITY DEFINER
    SET search_path TO 'pg_catalog'
    AS $function$
    DECLARE
        v_org_id INTEGER;
        v_user_id INTEGER;
        v_org_name TEXT;
    BEGIN
        PERFORM pg_catalog.pg_advisory_xact_lock(
            pg_catalog.hashtextextended(
                'sentinelai:register:email:' || p_email, 0
            )
        );

        PERFORM pg_catalog.pg_advisory_xact_lock(
            pg_catalog.hashtextextended(
                'sentinelai:register:org:' || p_org_name, 0
            )
        );

        IF EXISTS (
            SELECT 1
            FROM public.users AS u
            WHERE u.email = p_email
        ) THEN
            RETURN QUERY SELECT
                'email_exists'::TEXT,
                NULL::INTEGER,
                NULL::INTEGER,
                NULL::TEXT;
            RETURN;
        END IF;

        SELECT o.id, o.name
        INTO v_org_id, v_org_name
        FROM public.organizations AS o
        WHERE o.name = p_org_name;

        IF v_org_id IS NOT NULL THEN
            IF EXISTS (
                SELECT 1
                FROM public.users AS u
                WHERE u.org_id = v_org_id
            ) THEN
                RETURN QUERY SELECT
                    'organization_has_user'::TEXT,
                    NULL::INTEGER,
                    v_org_id,
                    v_org_name;
                RETURN;
            END IF;
        ELSE
            INSERT INTO public.organizations (name, api_key)
            VALUES (p_org_name, p_org_api_key)
            RETURNING id, name INTO v_org_id, v_org_name;
        END IF;

        INSERT INTO public.users (
            email, password_hash, role, org_id
        )
        VALUES (
            p_email, p_password_hash, 'admin', v_org_id
        )
        RETURNING id INTO v_user_id;

        INSERT INTO public.api_keys (
            org_id, name, key_hash, active
        )
        VALUES (
            v_org_id, 'Default API Key', p_api_key_hash, TRUE
        );

        RETURN QUERY SELECT
            'success'::TEXT,
            v_user_id,
            v_org_id,
            v_org_name;
    END;
    $function$
    """,
    """
    CREATE OR REPLACE FUNCTION app_private.valid_org_context()
    RETURNS boolean
    LANGUAGE sql
    STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog'
    AS $function$
        SELECT
            CASE
                WHEN current_setting(
                    'app.current_org', true
                ) ~ '^[1-9][0-9]*$'
                AND current_setting(
                    'app.current_org_signature', true
                ) ~ '^[0-9a-f]{64}$'
                THEN EXISTS (
                    SELECT 1
                    FROM app_private.rls_signing_secret AS s
                    WHERE s.id = 1
                      AND current_setting(
                          'app.current_org_signature', true
                      ) = encode(
                          public.hmac(
                              convert_to(
                                  'sentinelai:org:' ||
                                  current_setting(
                                      'app.current_org', true
                                  ),
                                  'UTF8'
                              ),
                              decode(s.secret_hex, 'hex'),
                              'sha256'
                          ),
                          'hex'
                      )
                )
                ELSE FALSE
            END;
    $function$
    """
]

with bootstrap_engine.begin() as conn:
    for function_sql in FUNCTIONS:
        conn.exec_driver_sql(function_sql)
    # Temporarily allow the authentication role to become
    # the owner of its security-definer functions.
    conn.execute(text("""
        GRANT CREATE ON SCHEMA app_private
        TO sentinel_auth_owner
    """))

    conn.execute(text("""
        ALTER FUNCTION app_private.lookup_api_key_org(text)
        OWNER TO sentinel_auth_owner
    """))

    conn.execute(text("""
        ALTER FUNCTION app_private.lookup_automation_key_org(text)
        OWNER TO sentinel_auth_owner
    """))

    conn.execute(text("""
        ALTER FUNCTION app_private.lookup_user_for_login(text)
        OWNER TO sentinel_auth_owner
    """))

    conn.execute(text("""
        ALTER FUNCTION app_private.register_organization_user(
            text, text, text, text, text
        )
        OWNER TO sentinel_auth_owner
    """))

    conn.execute(text("""
        ALTER FUNCTION app_private.valid_org_context()
        OWNER TO sentinel_rls_owner
    """))
    # Remove the temporary schema-creation permission.
    conn.execute(text("""
        REVOKE CREATE ON SCHEMA app_private
        FROM sentinel_auth_owner
    """))

print("Security-definer functions created and ownership configured.")

# --------------------------------------------------
# Security-definer function permissions
# --------------------------------------------------

with bootstrap_engine.begin() as conn:

    function_signatures = [
        "app_private.lookup_api_key_org(text)",
        "app_private.lookup_automation_key_org(text)",
        "app_private.lookup_user_for_login(text)",
        (
            "app_private.register_organization_user("
            "text, text, text, text, text)"
        ),
        "app_private.valid_org_context()",
    ]

    for signature in function_signatures:
        conn.execute(text(
            f"REVOKE ALL ON FUNCTION {signature} FROM PUBLIC"
        ))

    for signature in function_signatures:
        conn.execute(text(
            f"GRANT EXECUTE ON FUNCTION {signature} TO sentinel_app"
        ))

    for signature in function_signatures:
        conn.execute(text(
            f"GRANT EXECUTE ON FUNCTION {signature} "
            "TO sentinel_auth_owner"
        ))

    conn.execute(text("""
        GRANT EXECUTE ON FUNCTION app_private.valid_org_context()
        TO sentinel_rls_owner
    """))

print("Security-definer function permissions configured.")

# --------------------------------------------------
# Schema and application table permissions
# --------------------------------------------------

with bootstrap_engine.begin() as conn:

    conn.execute(text("""
        GRANT USAGE ON SCHEMA public
        TO sentinel_app, sentinel_auth_owner
    """))

    conn.execute(text("""
        GRANT USAGE ON SCHEMA app_private
        TO sentinel_app, sentinel_auth_owner
    """))

    # Application runtime permissions.
    conn.execute(text("""
        GRANT SELECT, INSERT, UPDATE, DELETE
        ON ALL TABLES IN SCHEMA public
        TO sentinel_app
    """))

    # Audit records are append-only for the application.
    conn.execute(text("""
        REVOKE UPDATE, DELETE
        ON public.audit_logs
        FROM sentinel_app
    """))

    # Authentication owner gets only the required tables.
    conn.execute(text("""
        GRANT SELECT, INSERT
        ON public.organizations, public.users, public.api_keys
        TO sentinel_auth_owner
    """))

    conn.execute(text("""
        GRANT SELECT
        ON public.automation_keys
        TO sentinel_auth_owner
    """))

    # Application runtime needs generated sequence values.
    conn.execute(text("""
        GRANT USAGE, SELECT
        ON ALL SEQUENCES IN SCHEMA public
        TO sentinel_app
    """))

    # Registration inserts into these three tables.
    conn.execute(text("""
        GRANT USAGE, SELECT
        ON SEQUENCE
            public.organizations_id_seq,
            public.users_id_seq,
            public.api_keys_id_seq
        TO sentinel_auth_owner
    """))

print("Schema, table, and sequence permissions configured.")

# --------------------------------------------------
# Authentication-owner RLS policies
# --------------------------------------------------

AUTH_POLICIES = [
    (
        "api_keys",
        "auth_owner_read_api_keys",
        "SELECT",
        "USING (true)"
    ),
    (
        "api_keys",
        "auth_owner_insert_api_keys",
        "INSERT",
        "WITH CHECK (true)"
    ),
    (
        "automation_keys",
        "auth_owner_read_automation_keys",
        "SELECT",
        "USING (true)"
    ),
    (
        "organizations",
        "auth_owner_read_organizations",
        "SELECT",
        "USING (true)"
    ),
    (
        "organizations",
        "auth_owner_insert_organizations",
        "INSERT",
        "WITH CHECK (true)"
    ),
    (
        "users",
        "auth_owner_read_users",
        "SELECT",
        "USING (true)"
    ),
    (
        "users",
        "auth_owner_insert_users",
        "INSERT",
        "WITH CHECK (true)"
    ),
]

with bootstrap_engine.begin() as conn:

    for table_name, policy_name, command, expression in AUTH_POLICIES:

        conn.execute(text(
            f"DROP POLICY IF EXISTS {policy_name} "
            f"ON public.{table_name}"
        ))

        conn.execute(text(
            f"""
            CREATE POLICY {policy_name}
            ON public.{table_name}
            AS PERMISSIVE
            FOR {command}
            TO sentinel_auth_owner
            {expression}
            """
        ))

print("Authentication-owner RLS policies configured.")

# --------------------------------------------------
# Store RLS signing secret
# --------------------------------------------------

with bootstrap_engine.begin() as conn:

    conn.execute(
        text("""
            INSERT INTO app_private.rls_signing_secret (
                id,
                secret_hex
            )
            VALUES (1, :secret)
            ON CONFLICT (id)
            DO UPDATE SET secret_hex = EXCLUDED.secret_hex
        """),
        {"secret": RLS_CONTEXT_SECRET}
    )

print("RLS signing secret stored securely.")


# --------------------------------------------------
# Enable and force PostgreSQL RLS
# --------------------------------------------------

from backend.scripts.enable_rls import main as enable_rls_main

enable_rls_main()

print("PostgreSQL Row-Level Security enabled.")
