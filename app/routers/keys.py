from __future__ import annotations

from fastapi import APIRouter, Depends, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db import get_db, utcnow
from ..errors import Problem
from ..models import ApiKey, User
from ..quotas import PLAN_LIMITS
from ..schemas import KeyCreatedOut, KeyCreateIn, KeyOut
from ..security import generate_api_key, get_current_user

router = APIRouter(prefix="/api/v1/keys", tags=["API keys"])


@router.get("", response_model=list[KeyOut], summary="List API keys")
def list_keys(
    user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> list[KeyOut]:
    keys = db.scalars(
        select(ApiKey).where(ApiKey.user_id == user.id).order_by(ApiKey.created_at.desc())
    ).all()
    return [KeyOut.model_validate(key) for key in keys]


@router.post(
    "",
    response_model=KeyCreatedOut,
    status_code=status.HTTP_201_CREATED,
    summary="Create an API key",
)
def create_key(
    payload: KeyCreateIn,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> KeyCreatedOut:
    active = db.scalar(
        select(func.count(ApiKey.id)).where(ApiKey.user_id == user.id, ApiKey.revoked_at.is_(None))
    )
    limit = PLAN_LIMITS[user.plan]["api_keys"]
    if int(active or 0) >= limit:
        raise Problem(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Key limit reached",
            f"Your plan allows {limit} active API keys. Revoke one first.",
        )

    raw, prefix, hashed = generate_api_key()
    key = ApiKey(user_id=user.id, name=payload.name, prefix=prefix, key_hash=hashed)
    db.add(key)
    db.commit()
    db.refresh(key)

    payload_out = KeyCreatedOut(key=raw, **KeyOut.model_validate(key).model_dump())
    return payload_out


@router.delete("/{key_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Revoke an API key")
def revoke_key(
    key_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> None:
    key = db.get(ApiKey, key_id)
    if key is None or key.user_id != user.id:
        raise Problem(status.HTTP_404_NOT_FOUND, "Key not found")
    if key.revoked_at is None:
        key.revoked_at = utcnow()
        db.commit()
