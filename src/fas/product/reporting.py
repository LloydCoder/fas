"""Stable, versioned benchmark-compatible result projection."""

from __future__ import annotations

from typing import Any


def benchmark_projection(
    analysis: dict[str, Any],
    findings: list[dict[str, Any]],
    *,
    producer_version: str,
    producer_commit: str | None,
    verification: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Project persisted FAS output without deriving or inventing security conclusions."""
    snapshot_ids = analysis.get("snapshot_ids", [])
    return {
        "schema_version": "1.0",
        "analysis_id": analysis["id"],
        "analysis_status": analysis["status"],
        "snapshot_id": snapshot_ids[-1] if snapshot_ids else None,
        "findings": findings,
        "verification": verification,
        "provenance": {
            "producer": "fas",
            "producer_version": producer_version,
            "producer_commit": producer_commit,
            "mode": "deterministic",
        },
    }
