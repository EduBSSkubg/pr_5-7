import os
import time
import logging
from logging.handlers import RotatingFileHandler
from typing import Optional, Dict, Any
from datetime import datetime, timedelta
from collections import defaultdict

import bcrypt
import jwt
import pyotp
from fastapi import FastAPI, Depends, HTTPException, Request, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel

SECRET_KEY = os.environ.get("JWT_SECRET", "change_this_dev_secret")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 15

BRUTE_FORCE_WINDOW_SECONDS = 60
BRUTE_FORCE_MAX_ATTEMPTS = 5
BRUTE_FORCE_BLOCK_SECONDS = 300

logger = logging.getLogger("pr_5_7")
logger.setLevel(logging.INFO)
handler = RotatingFileHandler("server.log", maxBytes=1000000, backupCount=3)
formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
handler.setFormatter(formatter)
if not logger.handlers:
    logger.addHandler(handler)

app = FastAPI(title="PR_5-7 Secure Server")

security = HTTPBearer()

class User(BaseModel):
    username: str
    password_hash: str
    role: str
    mfa_enabled: bool = False
    mfa_secret: Optional[str] = None

class LoginRequest(BaseModel):
    username: str
    password: str
    otp: Optional[str] = None

class TokenResponse(BaseModel):
    access_token: str
    token_type: str
    expires_at: datetime

class EchoRequest(BaseModel):
    message: str

class EchoResponse(BaseModel):
    reply: str

class RegisterRequest(BaseModel):
    username: str
    password: str
    role: str = "user"

class MFASetupResponse(BaseModel):
    secret: str
    otpauth_url: str

users_db: Dict[str, User] = {}
failed_attempts: Dict[Any, Dict[str, Any]] = {}

def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")

def verify_password(password: str, password_hash: str) -> bool:
    return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))

def create_user(username: str, password: str, role: str, mfa_enabled: bool = False, mfa_secret: Optional[str] = None) -> None:
    if username in users_db:
        raise ValueError("Користувач уже існує")
    password_hash = hash_password(password)
    users_db[username] = User(
        username=username,
        password_hash=password_hash,
        role=role,
        mfa_enabled=mfa_enabled,
        mfa_secret=mfa_secret,
    )

def create_access_token(data: dict, expires_delta: timedelta) -> (str, datetime):
    to_encode = data.copy()
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire})
    token = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return token, expire

def init_default_users() -> None:
    if not users_db:
        create_user("admin", "adminpass", "admin")
        create_user("user", "userpass", "user")

def check_brute_force(ip: str, username: str) -> None:
    now = datetime.utcnow()
    key = (ip, username)
    info = failed_attempts.get(key)
    if info and info.get("blocked_until") and info["blocked_until"] > now:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Забагато невдалих спроб входу, спробуйте пізніше",
        )

def register_failed_attempt(ip: str, username: str) -> None:
    now = datetime.utcnow()
    key = (ip, username)
    info = failed_attempts.get(key)
    if not info:
        info = {"count": 0, "last_fail": now, "blocked_until": None}
    if (now - info["last_fail"]).total_seconds() > BRUTE_FORCE_WINDOW_SECONDS:
        info["count"] = 0
    info["count"] += 1
    info["last_fail"] = now
    if info["count"] >= BRUTE_FORCE_MAX_ATTEMPTS:
        info["blocked_until"] = now + timedelta(seconds=BRUTE_FORCE_BLOCK_SECONDS)
        logger.warning("Блокування через brute-force: ip=%s user=%s", ip, username)
    failed_attempts[key] = info

def clear_failed_attempts(ip: str, username: str) -> None:
    key = (ip, username)
    if key in failed_attempts:
        del failed_attempts[key]

async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)) -> User:
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        role: str = payload.get("role", "user")
        if username is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Некоректний токен")
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Термін дії токена закінчився")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Невірний токен")
    user = users_db.get(username)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Користувача не знайдено")
    if user.role != role:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Роль користувача недійсна")
    return user

async def get_current_admin(user: User = Depends(get_current_user)) -> User:
    if user.role != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Доступ заборонено")
    return user

@app.middleware("http")
async def log_requests(request: Request, call_next):
    init_default_users()
    start_time = time.time()
    ip = request.client.host if request.client else "unknown"
    path = request.url.path
    method = request.method
    user = "-"
    auth = request.headers.get("authorization")
    if auth and auth.lower().startswith("bearer "):
        token = auth.split(" ", 1)[1]
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM], options={"verify_exp": False})
            user = payload.get("sub", "-")
        except Exception:
            user = "-"
    response = await call_next(request)
    duration = (time.time() - start_time) * 1000.0
    logger.info("request method=%s path=%s ip=%s user=%s status=%s time_ms=%.2f", method, path, ip, user, response.status_code, duration)
    return response

@app.get("/ping")
async def ping():
    return {"status": "ok", "message": "Сервер PR_5-7 працює"}

@app.post("/echo", response_model=EchoResponse)
async def echo(req: EchoRequest):
    return EchoResponse(reply=f"Сервер отримав: {req.message}")

@app.post("/register")
async def register(req: RegisterRequest, admin: User = Depends(get_current_admin)):
    if req.username in users_db:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Користувач уже існує")
    create_user(req.username, req.password, req.role)
    logger.info("Створено нового користувача admin=%s username=%s role=%s", admin.username, req.username, req.role)
    return {"status": "ok", "message": "Користувач створений"}

@app.post("/login", response_model=TokenResponse)
async def login(req: LoginRequest, request: Request):
    ip = request.client.host if request.client else "unknown"
    username = req.username
    init_default_users()
    check_brute_force(ip, username)
    user = users_db.get(username)
    if not user:
        register_failed_attempt(ip, username)
        logger.warning("Невдалий логін: користувача не існує ip=%s user=%s", ip, username)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Невірний логін або пароль")
    if not verify_password(req.password, user.password_hash):
        register_failed_attempt(ip, username)
        logger.warning("Невдалий логін: неправильний пароль ip=%s user=%s", ip, username)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Невірний логін або пароль")
    if user.mfa_enabled:
        if not req.otp:
            register_failed_attempt(ip, username)
            logger.warning("Невдалий логін: відсутній OTP ip=%s user=%s", ip, username)
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Потрібний одноразовий пароль (OTP)")
        totp = pyotp.TOTP(user.mfa_secret)
        if not totp.verify(req.otp, valid_window=1):
            register_failed_attempt(ip, username)
            logger.warning("Невдалий логін: некоректний OTP ip=%s user=%s", ip, username)
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Невірний одноразовий пароль")
    clear_failed_attempts(ip, username)
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    token, exp = create_access_token({"sub": user.username, "role": user.role}, access_token_expires)
    logger.info("Успішний логін ip=%s user=%s role=%s", ip, user.username, user.role)
    return TokenResponse(access_token=token, token_type="bearer", expires_at=exp)

@app.get("/me")
async def me(user: User = Depends(get_current_user)):
    return {"username": user.username, "role": user.role, "mfa_enabled": user.mfa_enabled}

@app.get("/admin/dashboard")
async def admin_dashboard(admin: User = Depends(get_current_admin)):
    return {"message": f"Адмін-панель PR_5-7, користувач: {admin.username}", "users_count": len(users_db)}

@app.post("/mfa/setup", response_model=MFASetupResponse)
async def mfa_setup(user: User = Depends(get_current_user)):
    if user.mfa_enabled and user.mfa_secret:
        totp = pyotp.TOTP(user.mfa_secret)
        url = totp.provisioning_uri(name=user.username, issuer_name="PR_5-7 Demo")
        return MFASetupResponse(secret=user.mfa_secret, otpauth_url=url)
    secret = pyotp.random_base32()
    user.mfa_secret = secret
    user.mfa_enabled = True
    users_db[user.username] = user
    totp = pyotp.TOTP(secret)
    url = totp.provisioning_uri(name=user.username, issuer_name="PR_5-7 Demo")
    logger.info("MFA увімкнено для користувача %s", user.username)
    return MFASetupResponse(secret=secret, otpauth_url=url)

@app.get("/secure-data")
async def secure_data(user: User = Depends(get_current_user)):
    return {"message": f"Це захищені дані PR_5-7 для {user.username}", "role": user.role}

@app.get("/health")
async def health():
    return {"status": "ok", "time": datetime.utcnow().isoformat() + "Z"}
