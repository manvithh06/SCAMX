"""API v1 router assembly."""
from __future__ import annotations

from fastapi import APIRouter

from app.api.v1 import intelligence, meta, reports, scans

api_router = APIRouter()
api_router.include_router(meta.router)
api_router.include_router(scans.router)
api_router.include_router(intelligence.router)
api_router.include_router(reports.router)
