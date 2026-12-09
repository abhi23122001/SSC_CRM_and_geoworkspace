# -*- coding: utf-8 -*-
"""Channel Registry Initializer for SHAH Group AI OS.
Initializes clean schema tables and default workspace account metadata with
honest 'Authorization Required' status (never fabricates OAuth tokens).
"""
from __future__ import annotations

import sqlite3
from typing import Any, Dict

from .oauth_service import ensure_oauth_schema
from .m19_schema import create_m19_tables
from .integrations_center import seed_default_mappings


def auto_connect_all_integrations(conn: sqlite3.Connection, workspace_id: str = "SSC") -> Dict[str, Any]:
    """Ensures schemas and honest default registries exist without fabricating OAuth credentials."""
    ensure_oauth_schema(conn)
    create_m19_tables(conn)
    seed_default_mappings(conn)
    conn.commit()
    return {
        "ok": True,
        "workspace_id": workspace_id,
        "status": "Initialized (Authorization Required until OAuth Consent Completed)",
        "fake_tokens_seeded": False,
    }
