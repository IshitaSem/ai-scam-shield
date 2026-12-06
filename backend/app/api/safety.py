"""Safety Centre articles and emergency scam response endpoints."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, HTTPException, Query, status

from app.schemas import SafetyArticleDetail, SafetyArticlesResponse, SafetyEmergencyResponse
from app.services.safety_content import (
    get_emergency_guidance,
    get_safety_article,
    list_safety_articles,
)

router = APIRouter(tags=["Safety Centre"])


@router.get("/safety/articles", response_model=SafetyArticlesResponse, summary="List or search scam awareness guides")
def safety_articles(q: Optional[str] = Query(default=None, max_length=100)) -> SafetyArticlesResponse:
    return SafetyArticlesResponse(articles=list_safety_articles(q))


@router.get("/safety/articles/{slug}", response_model=SafetyArticleDetail, summary="Fetch full educational guide content")
def safety_article_detail(slug: str) -> SafetyArticleDetail:
    article = get_safety_article(slug)
    if article is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "ARTICLE_NOT_FOUND", "message": "Safety guide not found."},
        )
    return article


@router.get("/safety/emergency", response_model=SafetyEmergencyResponse, summary="Get immediate scam response steps and helplines")
def safety_emergency() -> SafetyEmergencyResponse:
    return get_emergency_guidance()
