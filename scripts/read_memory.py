#!/usr/bin/env python3
"""
Read ZeroClaw memory entries directly from the SQLite database.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Read ZeroClaw memory entries from memory/brain.db"
    )
    parser.add_argument(
        "--workspace",
        type=Path,
        default=Path.cwd(),
        help="Workspace directory that contains memory/brain.db (default: current directory)",
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=None,
        help="Explicit path to brain.db (overrides --workspace)",
    )
    parser.add_argument("--key", help="Filter by exact memory key")
    parser.add_argument("--category", help="Filter by category")
    parser.add_argument("--session", help="Filter by session_id")
    parser.add_argument(
        "--limit",
        type=int,
        default=20,
        help="Maximum number of rows to return (default: 20)",
    )
    parser.add_argument(
        "--offset",
        type=int,
        default=0,
        help="Rows to skip before returning results (default: 0)",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text)",
    )
    return parser


def resolve_db_path(args: argparse.Namespace) -> Path:
    if args.db is not None:
        return args.db.expanduser().resolve()
    return args.workspace.expanduser().resolve() / "memory" / "brain.db"


def fetch_rows(
    db_path: Path,
    *,
    key: str | None,
    category: str | None,
    session: str | None,
    limit: int,
    offset: int,
) -> list[dict[str, object]]:
    if limit < 0:
        raise ValueError("--limit must be >= 0")
    if offset < 0:
        raise ValueError("--offset must be >= 0")
    if not db_path.exists():
        raise FileNotFoundError(f"database not found: {db_path}")

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        clauses: list[str] = []
        params: list[object] = []

        if key:
            clauses.append("key = ?")
            params.append(key)
        if category:
            clauses.append("category = ?")
            params.append(category)
        if session is not None:
            if session == "":
                clauses.append("session_id IS NULL")
            else:
                clauses.append("session_id = ?")
                params.append(session)

        where_sql = ""
        if clauses:
            where_sql = "WHERE " + " AND ".join(clauses)

        sql = f"""
            SELECT
                id,
                key,
                content,
                category,
                created_at,
                updated_at,
                session_id
            FROM memories
            {where_sql}
            ORDER BY datetime(updated_at) DESC, rowid DESC
            LIMIT ? OFFSET ?
        """
        params.extend([limit, offset])

        rows = conn.execute(sql, params).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def render_text(rows: list[dict[str, object]], db_path: Path) -> str:
    if not rows:
        return f"No memory entries found in {db_path}"

    chunks: list[str] = [f"DB: {db_path}", f"Rows: {len(rows)}", ""]
    for index, row in enumerate(rows, start=1):
        chunks.append(f"[{index}] {row['key']} ({row['category']})")
        chunks.append(f"  updated_at: {row['updated_at']}")
        if row["session_id"]:
            chunks.append(f"  session_id: {row['session_id']}")
        chunks.append(f"  content: {row['content']}")
        chunks.append("")
    return "\n".join(chunks).rstrip()


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    db_path = resolve_db_path(args)

    try:
        rows = fetch_rows(
            db_path,
            key=args.key,
            category=args.category,
            session=args.session,
            limit=args.limit,
            offset=args.offset,
        )
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        print(json.dumps({"db_path": str(db_path), "rows": rows}, ensure_ascii=False, indent=2))
    else:
        print(render_text(rows, db_path))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
