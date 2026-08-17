import sqlite3
from typing import Literal

import jwt
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from password_utils import hash_password, verify_password
from jwt_utils import create_access_token, decode_access_token



DATABASE = "medcare.db"



app = FastAPI(
    title="MedCare E-Prescription Authentication API",
    version="1.0.0",
)


security = HTTPBearer(auto_error=False)


def get_db():
    connection = sqlite3.connect(DATABASE)

    connection.row_factory = sqlite3.Row

    return connection


def init_database():
    connection = get_db()

    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS medical_staff (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            hashed_password TEXT NOT NULL,
            role TEXT NOT NULL CHECK (
                role IN ('doctor', 'pharmacist')
            )
        )
        """
    )

    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS prescriptions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            doctor_username TEXT NOT NULL,
            patient_code TEXT NOT NULL,
            medicine TEXT NOT NULL,
            dosage TEXT NOT NULL
        )
        """
    )

    connection.commit()
    connection.close()


@app.on_event("startup")
def startup():
    init_database()


class RegisterRequest(BaseModel):
    username: str = Field(
        min_length=3,
        max_length=50,
    )

    password: str = Field(
        min_length=8,
        max_length=128,
    )

    role: Literal["doctor", "pharmacist"]


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str


class PrescriptionRequest(BaseModel):
    patient_code: str = Field(
        min_length=1,
        max_length=100,
    )

    medicine: str = Field(
        min_length=1,
        max_length=200,
    )

    dosage: str = Field(
        min_length=1,
        max_length=200,
    )



def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
):
    """
    Đọc:
        Authorization: Bearer <JWT>

    Sau đó verify chữ ký và expiration.
    """

    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = credentials.credentials

    try:
        payload = decode_access_token(token)

        username = payload.get("sub")
        role = payload.get("role")

        if not username or role not in ["doctor", "pharmacist"]:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired token",
                headers={"WWW-Authenticate": "Bearer"},
            )

        return {
            "username": username,
            "role": role,
        }

    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )


def require_doctor(
    current_user: dict = Depends(get_current_user),
):
    """
    Chỉ Doctor được phép sử dụng endpoint này.
    """

    if current_user["role"] != "doctor":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Không đủ quyền hạn",
        )

    return current_user


@app.post(
    "/api/v1/medical/register",
    status_code=status.HTTP_201_CREATED,
)
def register(request: RegisterRequest):
    username = request.username.strip()

    connection = get_db()

    try:
        existing_user = connection.execute(
            """
            SELECT id
            FROM medical_staff
            WHERE username = ?
            """,
            (username,),
        ).fetchone()

        if existing_user:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Username already exists",
            )

        hashed_password = hash_password(request.password)

        connection.execute(
            """
            INSERT INTO medical_staff (
                username,
                hashed_password,
                role
            )
            VALUES (?, ?, ?)
            """,
            (
                username,
                hashed_password,
                request.role,
            ),
        )

        connection.commit()

        return {
            "message": "Đăng ký tài khoản thành công",
            "username": username,
            "role": request.role,
        }

    finally:
        connection.close()


@app.post(
    "/api/v1/medical/login",
    response_model=TokenResponse,
)
def login(request: LoginRequest):
    connection = get_db()

    try:
        user = connection.execute(
            """
            SELECT
                id,
                username,
                hashed_password,
                role
            FROM medical_staff
            WHERE username = ?
            """,
            (request.username,),
        ).fetchone()

    finally:
        connection.close()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Thông tin đăng nhập không chính xác",
            headers={"WWW-Authenticate": "Bearer"},
        )

    password_valid = verify_password(
        request.password,
        user["hashed_password"],
    )

    if not password_valid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Thông tin đăng nhập không chính xác",
            headers={"WWW-Authenticate": "Bearer"},
        )

    access_token = create_access_token(
        username=user["username"],
        role=user["role"],
    )

    return {
        "access_token": access_token,
        "token_type": "bearer",
    }


@app.post(
    "/api/v1/prescriptions",
)
def create_prescription(
    request: PrescriptionRequest,
    current_user: dict = Depends(require_doctor),
):
    connection = get_db()

    try:
        cursor = connection.execute(
            """
            INSERT INTO prescriptions (
                doctor_username,
                patient_code,
                medicine,
                dosage
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                current_user["username"],
                request.patient_code,
                request.medicine,
                request.dosage,
            ),
        )

        connection.commit()

        prescription_id = cursor.lastrowid

        return {
            "message": "Tạo đơn thuốc thành công",
            "prescription_id": prescription_id,
            "doctor": current_user["username"],
        }

    finally:
        connection.close()



@app.get(
    "/api/v1/prescriptions/view",
)
def view_prescriptions(
    current_user: dict = Depends(get_current_user),
):
    connection = get_db()

    try:
        prescriptions = connection.execute(
            """
            SELECT
                id,
                doctor_username,
                patient_code,
                medicine,
                dosage
            FROM prescriptions
            ORDER BY id DESC
            """
        ).fetchall()

        return {
            "viewer": current_user["username"],
            "role": current_user["role"],
            "prescriptions": [
                dict(prescription)
                for prescription in prescriptions
            ],
        }

    finally:
        connection.close()



@app.get("/")
def root():
    return {
        "message": "MedCare E-Prescription API is running"
    }