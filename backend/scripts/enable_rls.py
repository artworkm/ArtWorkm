
from sqlalchemy import text

from backend.app.database import engine


# Tables with an organization identifier directly on the row.
ORG_TABLES = {
    "organizations": "id",
    "security_events": "org_id",
    "analyses": "org_id",
    "incidents": "org_id",
    "investigations": "org_id",
    "agent_activity": "org_id",
    "notifications": "org_id",
    "automation_keys": "org_id",
    "api_keys": "org_id",
    "users": "org_id",
    "audit_logs": "org_id",
}


# Tables whose organization ownership is established through related rows.
RELATIONSHIP_POLICIES = {
    "detection_results": """
        EXISTS (
            SELECT 1
            FROM security_events AS se
            WHERE se.id = detection_results.event_id
        )
    """,
    "incident_detections": """
        EXISTS (
            SELECT 1
            FROM incidents AS i
            WHERE i.id = incident_detections.incident_id
        )
        AND
        EXISTS (
            SELECT 1
            FROM detection_results AS d
            WHERE d.id = incident_detections.detection_id
        )
    """,
}



def tenant_policy_expression(org_column):
    """
    Require a valid signed organization context and ensure
    rows belong to that organization.
    """
    return f"""
        CASE
            WHEN app_private.valid_org_context() IS NOT TRUE
            THEN FALSE

            ELSE {org_column} =
                current_setting(
                    'app.current_org', true
                )::integer
        END
    """


def relationship_policy_expression(relationship_condition):
    """
    Require a valid signed organization context before
    checking organization ownership through related rows.
    """
    return f"""
        CASE
            WHEN app_private.valid_org_context() IS NOT TRUE
            THEN FALSE

            ELSE (
                {relationship_condition}
            )
        END
    """



def main():
    # Check that every expected table exists before changing anything.
    expected_tables = (
        set(ORG_TABLES)
        | set(RELATIONSHIP_POLICIES)
    )

    with engine.begin() as conn:
        # Allow the authentication function owner to execute
        # the signed organization-context validation function.
        conn.execute(
            text("""
                GRANT EXECUTE
                ON FUNCTION app_private.valid_org_context()
                TO sentinel_auth_owner
            """)
        )

        existing_tables = set(
            conn.execute(
                text("""
                    SELECT tablename
                    FROM pg_tables
                    WHERE schemaname = 'public'
                """)
            ).scalars().all()
        )

        missing_tables = expected_tables - existing_tables

        if missing_tables:
            raise RuntimeError(
                "Cannot enable RLS. Missing tables: "
                + ", ".join(sorted(missing_tables))
            )

        # Enable RLS and create policies for direct organization tables.
        for table, org_column in ORG_TABLES.items():

            policy_name = f"{table}_tenant_isolation"

            expression = tenant_policy_expression(org_column)

            conn.execute(
                text(
                    f"ALTER TABLE {table} "
                    "ENABLE ROW LEVEL SECURITY"
                )
            )

            conn.execute(
                text(
                    f"ALTER TABLE {table} "
                    "FORCE ROW LEVEL SECURITY"
                )
            )

            conn.execute(
                text(
                    f"DROP POLICY IF EXISTS "
                    f"{policy_name} ON {table}"
                )
            )

            conn.execute(
                text(f"""
                    CREATE POLICY {policy_name}
                    ON {table}
                    USING ({expression})
                    WITH CHECK ({expression})
                """)
            )

        # Enable RLS and create policies for relationship-based tables.
        for table, relationship_condition in RELATIONSHIP_POLICIES.items():

            policy_name = f"{table}_tenant_isolation"

            expression = relationship_policy_expression(
                relationship_condition
            )

            conn.execute(
                text(
                    f"ALTER TABLE {table} "
                    "ENABLE ROW LEVEL SECURITY"
                )
            )

            conn.execute(
                text(
                    f"ALTER TABLE {table} "
                    "FORCE ROW LEVEL SECURITY"
                )
            )

            conn.execute(
                text(
                    f"DROP POLICY IF EXISTS "
                    f"{policy_name} ON {table}"
                )
            )

            conn.execute(
                text(f"""
                    CREATE POLICY {policy_name}
                    ON {table}
                    USING ({expression})
                    WITH CHECK ({expression})
                """)
            )

    print(
        "RLS successfully enabled and forced on "
        f"{len(expected_tables)} tenant-scoped tables."
    )


if __name__ == "__main__":
    main()
