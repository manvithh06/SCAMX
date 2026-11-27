"""Intelligence graph endpoints."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.errors import NotFoundError
from app.db.session import get_db
from app.schemas.intelligence import GraphResponse
from app.services import graph_service

router = APIRouter(prefix="/intelligence", tags=["intelligence"])


@router.get(
    "/graph",
    response_model=GraphResponse,
    summary="Evidence-backed indicator graph",
    description=(
        "Every node and edge corresponds to stored evidence from a real scan. "
        "Edges carry an explicit relationship type and a plain-language note "
        "explaining why they exist. No edge asserts shared attacker ownership."
    ),
)
async def get_graph(
    db: Session = Depends(get_db),
    node_limit: int = Query(default=300, ge=10, le=1000),
    include_demo: bool = Query(default=True),
    kind: list[str] | None = Query(default=None, description="Filter by indicator kind."),
    search: str | None = Query(default=None, max_length=200),
    scan_id: str | None = Query(default=None, description="Restrict to one investigation."),
    min_occurrences: int = Query(default=1, ge=1, le=100),
) -> GraphResponse:
    return graph_service.build_graph(
        db,
        node_limit=node_limit,
        include_demo=include_demo,
        kinds=kind,
        search=search,
        scan_id=scan_id,
        min_occurrences=min_occurrences,
    )


@router.get(
    "/indicators/{kind}/{value:path}",
    summary="Every scan that referenced one indicator",
)
async def get_indicator(kind: str, value: str, db: Session = Depends(get_db)) -> dict:
    data = graph_service.indicator_neighbourhood(db, kind, value)
    if not data:
        raise NotFoundError(f"No {kind} indicator recorded with value '{value}'.")
    return data
