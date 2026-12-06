"""User notifications endpoints for the topbar bell popover."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_active_user
from app.database import ensure_utc, get_db
from app.models import Notification, User
from app.schemas import NotificationItem, NotificationReadResponse, NotificationsResponse

router = APIRouter(tags=["Notifications"])


@router.get("/notifications", response_model=NotificationsResponse, summary="Get user notifications")
def list_notifications(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_active_user),
) -> NotificationsResponse:
    stmt = select(Notification).where(Notification.user_id == user.id)
    if not user.is_demo:
        stmt = stmt.where(Notification.is_demo.is_(False))
    rows = list(
        db.execute(
            stmt.order_by(desc(Notification.created_at)).limit(30)
        ).scalars().all()
    )
    items = [
        NotificationItem(
            id=n.id,
            title=n.title,
            body=n.body,
            severity=n.severity,  # type: ignore[arg-type]
            read=n.is_read,
            isDemo=n.is_demo,
            createdAt=ensure_utc(n.created_at).isoformat().replace("+00:00", "Z"),
        )
        for n in rows
    ]
    unread_count = sum(1 for item in items if not item.read)
    return NotificationsResponse(unreadCount=unread_count, items=items)


@router.patch(
    "/notifications/{notification_id}/read",
    response_model=NotificationReadResponse,
    summary="Mark a notification as read",
)
def mark_notification_read(
    notification_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_active_user),
) -> NotificationReadResponse:
    row = db.execute(
        select(Notification).where(
            Notification.id == notification_id,
            Notification.user_id == user.id,
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "NOTIFICATION_NOT_FOUND", "message": "Notification not found."},
        )
    row.is_read = True
    db.commit()
    return NotificationReadResponse(id=row.id, read=True)
