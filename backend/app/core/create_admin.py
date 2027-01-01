"""One-time CLI for creating an admin account without a public registration route."""

import os

from sqlalchemy import select

from app.core.security import hash_password
from app.database.session import create_session
from app.models.entities import User


def main() -> None:
    email = os.environ.get("ADMIN_EMAIL", "").strip().lower()
    username = os.environ.get("ADMIN_USERNAME", "").strip()
    password = os.environ.get("ADMIN_PASSWORD", "")
    if not email or not username or len(password) < 12:
        raise SystemExit(
            "Set ADMIN_EMAIL, ADMIN_USERNAME, and ADMIN_PASSWORD "
            "(at least 12 characters) before running this command."
        )

    db = create_session()
    try:
        existing = db.execute(
            select(User).where((User.email == email) | (User.username == username))
        ).scalar_one_or_none()
        if existing is not None:
            raise SystemExit(
                "An account with this email or username already exists; "
                "this command will not change roles or credentials."
            )
        db.add(
            User(
                email=email,
                username=username,
                password_hash=hash_password(password),
                role="admin",
                is_active=True,
            )
        )
        db.commit()
        print(f"Created admin account '{username}'.")
    finally:
        db.close()


if __name__ == "__main__":
    main()
