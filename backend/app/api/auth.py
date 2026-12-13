from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.session import get_db
from app.models.entities import User
from app.models.security_entities import AuthorizedOperatorId, UserSecurityProfile
from app.schemas.schemas import (
    AuthTokenResponse,
    LoginRequest,
    RegisterRequest,
    SettingsUpdateRequest,
    UserResponse,
    VerifyEmailRequest,
)
from app.security.auth import (
    create_access_token,
    get_current_user,
    hash_password,
    verify_password,
)
from app.security.auth_guard import (
    MAX_FAILED_ATTEMPTS,
    check_and_record_failed_attempt,
    clear_failed_attempts,
    ensure_auth_security_seed,
    ensure_user_profile,
    generate_otp,
    hash_otp,
    validate_strict_email,
    validate_strong_password,
)
from app.services.audit import log_audit_event

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


def _to_user_response(db: Session, user: User) -> UserResponse:
    prof = ensure_user_profile(db, user)
    return UserResponse(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        role=user.role,
        operator_id=prof.operator_id,
        is_email_verified=prof.is_email_verified,
        is_active=user.is_active,
        theme_preference=user.theme_preference,
        notifications_enabled=user.notifications_enabled,
        created_at=user.created_at,
        last_login_at=user.last_login_at,
    )


@router.post("/login", response_model=AuthTokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    ensure_auth_security_seed(db)
    try:
        normalized_email = validate_strict_email(payload.email)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    user = db.query(User).filter(User.email == normalized_email).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials or unregistered account.",
        )

    prof = ensure_user_profile(db, user)

    # Check active brute-force lockout
    if prof.locked_until is not None:
        locked_until = prof.locked_until
        if locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        if locked_until > now:
            secs_left = int((locked_until - now).total_seconds())
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail=f"Account temporarily locked due to repeated failed attempts. Retry in {secs_left}s.",
            )
        clear_failed_attempts(db, prof)

    # Validate Operator ID if supplied (enforced by Login Portal UI)
    if payload.operator_id is not None:
        if payload.operator_id.strip().upper() != prof.operator_id.upper():
            lock_secs = check_and_record_failed_attempt(db, prof)
            log_audit_event(
                db,
                action="login_failed_invalid_operator_id",
                resource_type="user",
                user_id=user.id,
                resource_id=str(user.id),
                details=f"Rejected invalid Operator ID '{payload.operator_id}'.",
            )
            if lock_secs:
                raise HTTPException(
                    status_code=status.HTTP_423_LOCKED,
                    detail=f"Too many failed attempts. Account locked for {lock_secs}s.",
                )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid Operator ID for this account.",
            )

    if not verify_password(payload.password, user.hashed_password):
        lock_secs = check_and_record_failed_attempt(db, prof)
        log_audit_event(
            db,
            action="login_failed_bad_password",
            resource_type="user",
            user_id=user.id,
            resource_id=str(user.id),
        )
        if lock_secs:
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail=f"Account locked for {lock_secs}s after {MAX_FAILED_ATTEMPTS} consecutive failures.",
            )
        remaining = max(0, MAX_FAILED_ATTEMPTS - prof.failed_login_attempts)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid email or password ({remaining} attempt(s) remaining before lockout).",
        )

    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User account is disabled.")

    if not prof.is_email_verified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Email verification required before login. Verify your 6-digit security code first.",
        )

    clear_failed_attempts(db, prof)
    user.last_login_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(user)

    log_audit_event(db, action="user_login", resource_type="user", user_id=user.id, resource_id=prof.operator_id)
    token = create_access_token(user_id=user.id, email=user.email, role=user.role)
    return AuthTokenResponse(access_token=token, user=_to_user_response(db, user))


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, db: Session = Depends(get_db)):
    ensure_auth_security_seed(db)
    settings = get_settings()

    try:
        normalized_email = validate_strict_email(payload.email)
        validate_strong_password(payload.password)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    op_id = payload.operator_id.strip().upper()
    op_record = db.query(AuthorizedOperatorId).filter(AuthorizedOperatorId.operator_id == op_id).first()
    if not op_record or op_record.is_claimed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or already claimed Operator ID. Only pre-authorized organization IDs can register.",
        )

    if db.query(User).filter(User.email == normalized_email).first():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    user = User(
        email=normalized_email,
        full_name=payload.full_name.strip(),
        hashed_password=hash_password(payload.password),
        role=op_record.assigned_role,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    from datetime import timedelta

    otp_code = generate_otp()
    prof = UserSecurityProfile(
        user_id=user.id,
        operator_id=op_id,
        is_email_verified=False,
        verification_code_hash=hash_otp(otp_code),
        verification_expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
    )
    db.add(prof)
    op_record.is_claimed = True
    db.commit()

    log_audit_event(db, action="user_register_pending_verification", resource_type="user", user_id=user.id, resource_id=op_id)

    resp = {
        "requires_verification": True,
        "email": user.email,
        "operator_id": op_id,
        "message": "Account created. Enter the 6-digit verification code to activate login.",
    }
    if settings.APP_ENV == "development":
        resp["dev_verification_code"] = otp_code
    return resp


@router.post("/verify-email", response_model=AuthTokenResponse)
def verify_email(payload: VerifyEmailRequest, db: Session = Depends(get_db)):
    normalized = payload.email.strip().lower()
    user = db.query(User).filter(User.email == normalized).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found.")

    prof = ensure_user_profile(db, user)
    if prof.is_email_verified:
        token = create_access_token(user_id=user.id, email=user.email, role=user.role)
        return AuthTokenResponse(access_token=token, user=_to_user_response(db, user))

    now = datetime.now(timezone.utc)
    exp = prof.verification_expires_at
    if exp is not None and exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    if not prof.verification_code_hash or not exp or exp < now:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Verification code expired.")

    if hash_otp(payload.code) != prof.verification_code_hash:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid verification code.")

    prof.is_email_verified = True
    prof.verification_code_hash = None
    prof.verification_expires_at = None
    user.last_login_at = now
    db.commit()
    db.refresh(user)

    log_audit_event(db, action="email_verified", resource_type="user", user_id=user.id, resource_id=prof.operator_id)
    token = create_access_token(user_id=user.id, email=user.email, role=user.role)
    return AuthTokenResponse(access_token=token, user=_to_user_response(db, user))


@router.get("/me", response_model=UserResponse)
def get_me(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return _to_user_response(db, current_user)


@router.put("/settings", response_model=UserResponse)
def update_settings(
    payload: SettingsUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if payload.full_name is not None:
        current_user.full_name = payload.full_name.strip()
    if payload.theme_preference is not None:
        current_user.theme_preference = payload.theme_preference
    if payload.notifications_enabled is not None:
        current_user.notifications_enabled = payload.notifications_enabled

    db.commit()
    db.refresh(current_user)
    log_audit_event(
        db,
        action="settings_updated",
        resource_type="user",
        user_id=current_user.id,
        resource_id=str(current_user.id),
    )
    return _to_user_response(db, current_user)


@router.get("/demo-hint")
def demo_hint():
    settings = get_settings()
    if settings.APP_ENV != "development":
        return {"enabled": False}
    return {
        "enabled": True,
        "email": settings.DEMO_ADMIN_EMAIL,
        "operator_id": "CT-ADMIN-0001",
        "note": "Local development demo administrator account.",
    }
