from __future__ import annotations

import hashlib
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Optional

import dns.exception
import dns.resolver
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.entities import User
from app.models.security_entities import AuthorizedOperatorId, UserSecurityProfile

DISPOSABLE_OR_FAKE_DOMAINS = {
    "mailinator.com",
    "tempmail.com",
    "temp-mail.org",
    "10minutemail.com",
    "guerrillamail.com",
    "yopmail.com",
    "trashmail.com",
    "fakeinbox.com",
    "throwaway.email",
    "sharklasers.com",
    "getnada.com",
    "maildrop.cc",
    "dispostable.com",
    "example.com",
    "example.org",
    "example.net",
    "test.com",
    "fake.com",
    "dummy.com",
    "invalid.com",
    "localhost",
}

DUMMY_LOCAL_PARTS = {
    "fake",
    "test",
    "asdf",
    "qwerty",
    "1234",
    "12345",
    "123456",
    "none",
    "null",
    "dummy",
    "spam",
    "aaa",
    "abc",
}

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 5

SEED_OPERATOR_IDS = [
    ("CT-ADMIN-0001", "admin"),
    ("CT-SOC-1001", "admin"),
    ("CT-SOC-1002", "admin"),
    ("CT-SOC-1003", "admin"),
    ("CT-ENG-2001", "admin"),
    ("CT-ENG-2002", "admin"),
]


def hash_otp(code: str) -> str:
    return hashlib.sha256(code.strip().encode("utf-8")).hexdigest()


def generate_otp() -> str:
    return f"{secrets.randbelow(900000) + 100000}"


def validate_strict_email(email: str) -> str:
    """
    Enforces genuine email validation:
      - Rejects disposable/fake domains and obvious dummy local parts
      - Verifies MX or A DNS record exists for external domains (rejects NXDOMAIN fake domains)
    """
    settings = get_settings()
    normalized = email.strip().lower()

    if "@" not in normalized:
        raise ValueError("Invalid email address format.")
    local_part, domain = normalized.rsplit("@", 1)

    # Explicitly allow configured local development demo email
    if settings.APP_ENV == "development" and normalized == settings.DEMO_ADMIN_EMAIL.lower():
        return normalized

    if len(local_part) < 2 or local_part in DUMMY_LOCAL_PARTS or re.fullmatch(r"(\d+|(.)\2{2,})", local_part):
        raise ValueError("Fake or dummy email usernames are not permitted. Use a valid institutional or work email.")

    if domain in DISPOSABLE_OR_FAKE_DOMAINS or domain.endswith((".local", ".test", ".invalid", ".localhost", ".example")):
        raise ValueError(f"Disposable or fake email domain '{domain}' is blocked.")

    # Verify DNS MX/A record when DNS resolver is reachable
    resolver = dns.resolver.Resolver()
    resolver.timeout = 2.0
    resolver.lifetime = 2.0
    try:
        has_mx = False
        try:
            answers = resolver.resolve(domain, "MX")
            has_mx = len(answers) > 0
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            has_mx = False

        if not has_mx:
            try:
                a_answers = resolver.resolve(domain, "A")
                if len(a_answers) == 0:
                    raise ValueError(f"Email domain '{domain}' cannot receive mail.")
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer) as exc:
                raise ValueError(f"Email domain '{domain}' does not exist. Fake domains are not permitted.") from exc
    except (dns.resolver.LifetimeTimeout, dns.exception.Timeout, dns.resolver.NoNameservers):
        # If offline/sandboxed DNS is unreachable, still block known fake domains above
        pass

    return normalized


def validate_strong_password(password: str) -> str:
    if len(password) < 10:
        raise ValueError("Password must be at least 10 characters long.")
    if not re.search(r"[A-Z]", password):
        raise ValueError("Password must include at least one uppercase letter.")
    if not re.search(r"[a-z]", password):
        raise ValueError("Password must include at least one lowercase letter.")
    if not re.search(r"\d", password):
        raise ValueError("Password must include at least one digit.")
    if not re.search(r"[^A-Za-z0-9]", password):
        raise ValueError("Password must include at least one special character.")
    return password


def ensure_auth_security_seed(db: Session) -> None:
    for op_id, role in SEED_OPERATOR_IDS:
        exists = db.query(AuthorizedOperatorId).filter(AuthorizedOperatorId.operator_id == op_id).first()
        if not exists:
            db.add(AuthorizedOperatorId(operator_id=op_id, assigned_role=role, is_claimed=False))
    db.commit()

    settings = get_settings()
    admin = db.query(User).filter(User.email == settings.DEMO_ADMIN_EMAIL.lower()).first()
    if admin:
        prof = db.query(UserSecurityProfile).filter(UserSecurityProfile.user_id == admin.id).first()
        if not prof:
            db.add(
                UserSecurityProfile(
                    user_id=admin.id,
                    operator_id="CT-ADMIN-0001",
                    is_email_verified=True,
                )
            )
            op_row = db.query(AuthorizedOperatorId).filter(AuthorizedOperatorId.operator_id == "CT-ADMIN-0001").first()
            if op_row:
                op_row.is_claimed = True
            db.commit()


def ensure_user_profile(db: Session, user: User) -> UserSecurityProfile:
    ensure_auth_security_seed(db)
    prof = db.query(UserSecurityProfile).filter(UserSecurityProfile.user_id == user.id).first()
    if not prof:
        prof = UserSecurityProfile(
            user_id=user.id,
            operator_id=f"CT-USR-{user.id:04d}",
            is_email_verified=True,
        )
        db.add(prof)
        db.commit()
        db.refresh(prof)
    return prof


def check_and_record_failed_attempt(db: Session, prof: UserSecurityProfile) -> Optional[int]:
    """Increments failed attempts; returns lockout remaining seconds if locked."""
    now = datetime.now(timezone.utc)
    prof.failed_login_attempts += 1
    prof.last_failed_at = now
    remaining = None
    if prof.failed_login_attempts >= MAX_FAILED_ATTEMPTS:
        prof.locked_until = now + timedelta(minutes=LOCKOUT_MINUTES)
        remaining = LOCKOUT_MINUTES * 60
    db.commit()
    return remaining


def clear_failed_attempts(db: Session, prof: UserSecurityProfile) -> None:
    prof.failed_login_attempts = 0
    prof.locked_until = None
    db.commit()
