import bcrypt


def hash_password(password: str) -> str:
    """
    Hash password bằng bcrypt.
    bcrypt.gensalt() tự tạo salt ngẫu nhiên.
    """
    password_bytes = password.encode("utf-8")

    salt = bcrypt.gensalt()

    hashed = bcrypt.hashpw(password_bytes, salt)

    return hashed.decode("utf-8")


def verify_password(password: str, hashed_password: str) -> bool:
    """
    So sánh password người dùng nhập với bcrypt hash
    đã lưu trong database.
    """
    password_bytes = password.encode("utf-8")
    hashed_bytes = hashed_password.encode("utf-8")

    return bcrypt.checkpw(password_bytes, hashed_bytes)