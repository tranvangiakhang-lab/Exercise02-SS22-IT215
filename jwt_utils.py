import os
from datetime import datetime, timedelta, timezone

import jwt
from dotenv import load_dotenv


load_dotenv()

MEDCARE_SECRET_KEY = os.getenv("MEDCARE_SECRET_KEY")

if not MEDCARE_SECRET_KEY:
    raise RuntimeError(
        "MEDCARE_SECRET_KEY chưa được cấu hình trong file .env"
    )


ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 20


def create_access_token(username: str, role: str) -> str:
    """
    Tạo JWT gồm:
    - sub
    - role
    - iat
    - exp

    Token hết hạn chính xác 20 phút sau thời điểm phát hành.
    """

    now = datetime.now(timezone.utc)

    iat = int(now.timestamp())

    expiration = now + timedelta(
        minutes=ACCESS_TOKEN_EXPIRE_MINUTES
    )

    exp = int(expiration.timestamp())

    payload = {
        "sub": username,
        "role": role,
        "iat": iat,
        "exp": exp,
    }

    token = jwt.encode(
        payload,
        MEDCARE_SECRET_KEY,
        algorithm=ALGORITHM,
    )

    return token


def decode_access_token(token: str) -> dict:
    """
    Decode và verify JWT.

    PyJWT sẽ tự kiểm tra:
    - Signature
    - Algorithm
    - exp
    """

    payload = jwt.decode(
        token,
        MEDCARE_SECRET_KEY,
        algorithms=[ALGORITHM],
    )

    return payload