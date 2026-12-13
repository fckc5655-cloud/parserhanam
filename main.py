"""
================================================================================
PARSER — панель управления (per-user профили + парсер трибун Discord)
================================================================================

УСТАНОВКА:
    pip install fastapi uvicorn aiohttp websockets pydantic

ЗАПУСК:
    uvicorn main:app --host 0.0.0.0 --port 8000

СТАТИКА:
    static/style.css   — оформление (темы, свой акцент, фон, лёгкий режим)
    static/theme.js    — панель оформления
    static/icons.js    — собственный набор SVG-иконок (без эмодзи и CDN)
"""

import os
import re
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))


def _resolve_storage_dir() -> Path:
    if os.environ.get("VERCEL") or os.environ.get("RENDER"):
        tmp_dir = Path("/tmp")
        if tmp_dir.exists():
            return tmp_dir
    try:
        test_file = BASE_DIR / ".write_test"
        with open(test_file, "w", encoding="utf-8") as f:
            f.write("ok")
        test_file.unlink()
        return BASE_DIR
    except OSError:
        return Path("/tmp")


STORAGE_DIR = _resolve_storage_dir()

import asyncio
import hashlib
import hmac
import json
import secrets
import time
import urllib.error
import urllib.request
from collections import defaultdict, deque
from typing import Any, Deque, Dict, List, Optional, Tuple

import aiohttp
import websockets
from fastapi import Cookie, Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel

# ==============================================================================
# КОНФИГУРАЦИЯ И БЕЗОПАСНОСТЬ
# ==============================================================================

ADMIN_USERNAME = os.environ.get("PARSER_ADMIN_LOGIN", "eurobass")
# Пароль админа: из переменной окружения, иначе значение по умолчанию.
ADMIN_PASSWORD = os.environ.get("PARSER_ADMIN_PASSWORD", "sosal")

DATA_FILE = STORAGE_DIR / "data.json"
REDIS_STATE_KEY = "parser_discord_stage_state_v1"

DEFAULT_UPSTASH_URL = "https://pet-cougar-227199.upstash.io"
DEFAULT_UPSTASH_TOKEN = "gQAAAAAAA3d_AAIgcDJkODllODE4OTA5NWU0M2UwYmIxYzZkOTQ4OGQzMDljNA"

SESSION_COOKIE_NAME = "parser_session"
SESSION_TTL_SECONDS = 86400 * 7
SESSION_TOUCH_SECONDS = 60

DISCORD_API_BASE = "https://discord.com/api/v9"
DISCORD_GATEWAY_URL = "wss://gateway.discord.gg/?v=9&encoding=json"

# Параметры безопасности паролей и логинов
PASSWORD_MIN_LEN = 8
PASSWORD_MAX_LEN = 128
PBKDF2_ITERATIONS = 260_000
LOGIN_RE = re.compile(r"^[A-Za-z0-9_.\-]{3,32}$")
# Символы, из которых генерируется ID аккаунта (без похожих: 0/O, 1/I/l)
ID_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
ID_LENGTH = 8
ID_CUSTOM_MAX = 24
ID_RE = re.compile(r"^[A-Za-z0-9_\-]{%d,%d}$" % (3, ID_CUSTOM_MAX))

# Папка со статикой (стили, скрипт тем, иконки)
STATIC_DIR = BASE_DIR / "static"
STATIC_FILES = {
    "style.css": "text/css",
    "theme.js": "application/javascript",
    "icons.js": "application/javascript",
}

# {session_token: {"username", "role", "exp", "ip", "ua", "created", "last_seen"}}
ACTIVE_SESSIONS: Dict[str, Dict[str, Any]] = {}

# Защита от брутфорса и флуда
AUTH_ATTEMPTS: Dict[str, Deque[float]] = defaultdict(deque)
API_RATE_LIMIT: Dict[str, Deque[float]] = defaultdict(deque)
BLOCKED_IPS: Dict[str, float] = {}
# Лимит регистраций с одного IP
REGISTRATIONS: Dict[str, Deque[float]] = defaultdict(deque)

MAX_AUTH_ATTEMPTS = 8
AUTH_WINDOW = 300
MAX_REGISTRATIONS_PER_DAY = 5
API_LIMIT_PER_MINUTE = 90
# Сколько парсингов может идти одновременно и сколько ждём Discord
PARSE_SEMAPHORE = asyncio.Semaphore(4)
PARSE_TIMEOUT_SECONDS = 45
# Живой мониторинг трибуны (только админ)
WATCH_INTERVAL_SECONDS = 8
WATCH_IDLE_SECONDS = 180
WATCH_MAX_SECONDS = 3600
WATCHES: Dict[str, Dict[str, Any]] = {}
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com data:; "
        "script-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob: https:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    ),
}

app = FastAPI(title="Parser", docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    response = await call_next(request)
    for key, value in SECURITY_HEADERS.items():
        # CSP не отдаём для HTML: страница несёт свою политику в <meta>, иначе браузер
        # применяет две политики и блокирует часть скриптов/шрифтов
        if key == "Content-Security-Policy" and response.headers.get("content-type", "").startswith("text/html"):
            continue
        response.headers.setdefault(key, value)
    if request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


# ==============================================================================
# ЗАЩИТА ОТ БРУТФОРСА, RATE LIMIT И ХЭШИРОВАНИЕ
# ==============================================================================

def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    real_ip = request.headers.get("x-real-ip")
    if real_ip:
        return real_ip.strip()
    return request.client.host if request.client else "unknown"


def is_https(request: Request) -> bool:
    proto = (request.headers.get("x-forwarded-proto") or request.url.scheme or "").split(",")[0].strip()
    return proto.lower() == "https"


def mask_ip(ip: str) -> str:
    """Маскировка IP для не-админов: 203.0.113.45 -> 203.0.113.x"""
    if not ip or ip == "unknown":
        return "—"
    if ":" in ip:  # IPv6
        parts = ip.split(":")
        return ":".join(parts[:3]) + ":…"
    parts = ip.split(".")
    if len(parts) == 4:
        return ".".join(parts[:3] + ["x"])
    return ip


def check_auth_guard(ip: str) -> None:
    now = time.time()
    if ip in BLOCKED_IPS:
        if BLOCKED_IPS[ip] > now:
            remain = int(BLOCKED_IPS[ip] - now)
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Слишком много неудачных попыток. Блокировка на {remain} сек."
            )
        del BLOCKED_IPS[ip]

    q = AUTH_ATTEMPTS[ip]
    while q and now - q[0] > AUTH_WINDOW:
        q.popleft()
    if len(q) >= MAX_AUTH_ATTEMPTS:
        BLOCKED_IPS[ip] = now + AUTH_WINDOW
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Превышен лимит попыток входа/регистрации. Подождите 5 минут."
        )


def record_failed_auth(ip: str) -> None:
    AUTH_ATTEMPTS[ip].append(time.time())


def check_register_limit(ip: str) -> None:
    now = time.time()
    q = REGISTRATIONS[ip]
    while q and now - q[0] > 86400:
        q.popleft()
    if len(q) >= MAX_REGISTRATIONS_PER_DAY:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="С этого IP уже создано слишком много аккаунтов за сутки."
        )


def enforce_api_rate_limit(request: Request) -> None:
    ip = get_client_ip(request)
    now = time.time()
    q = API_RATE_LIMIT[ip]
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= API_LIMIT_PER_MINUTE:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Слишком много запросов в минуту. Снизьте частоту."
        )
    q.append(now)


def hash_password(password: str, salt: Optional[str] = None) -> str:
    """PBKDF2-HMAC-SHA256 с солью на пароль и 260k итераций."""
    if salt is None:
        salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), PBKDF2_ITERATIONS
    ).hex()
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt}${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        if stored_hash.startswith("pbkdf2_sha256$"):
            _, iters, salt, expected = stored_hash.split("$", 3)
            actual = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), salt.encode("utf-8"), int(iters)
            ).hex()
        elif "$" in stored_hash:  # старый формат salt$hash
            salt, expected = stored_hash.split("$", 1)
            actual = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), salt.encode("utf-8"), 150_000
            ).hex()
        else:
            return False
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


def password_problems(password: str, username: str = "") -> List[str]:
    problems: List[str] = []
    if len(password) < PASSWORD_MIN_LEN:
        problems.append(f"не короче {PASSWORD_MIN_LEN} символов")
    if len(password) > PASSWORD_MAX_LEN:
        problems.append(f"не длиннее {PASSWORD_MAX_LEN} символов")
    if not re.search(r"[A-Za-zА-Яа-яЁё]", password):
        problems.append("хотя бы одна буква")
    if not re.search(r"\d", password):
        problems.append("хотя бы одна цифра")
    if re.search(r"\s", password):
        problems.append("без пробелов")
    low = password.lower()
    if low in COMMON_PASSWORDS:
        problems.append("не из списка самых частых паролей")
    if username and username.lower() in low:
        problems.append("не содержать логин")
    if len(set(password)) < 4:
        problems.append("не из одинаковых символов")
    return problems


COMMON_PASSWORDS = {
    "12345678", "123456789", "1234567890", "qwerty123", "qwertyui", "password",
    "password1", "password123", "iloveyou", "11111111", "00000000", "abc12345",
    "admin123", "administrator", "qwerty1234", "1q2w3e4r", "letmein123",
    "welcome1", "monkey123", "dragon123", "sunshine1", "princess1", "football1",
    "sosal", "sosal123", "govno123", "parol123", "пароль123",
}


def generate_account_id() -> str:
    """Случайный читаемый ID аккаунта (без похожих символов)."""
    return "".join(secrets.choice(ID_ALPHABET) for _ in range(ID_LENGTH))


def ensure_unique_id(data: Dict[str, Any], custom: Optional[str] = None) -> str:
    taken = {str(u.get("account_id", "")) for u in data.get("users", [])}
    if custom:
        value = custom.strip()
        if not ID_RE.match(value):
            raise HTTPException(
                status_code=400,
                detail=f"ID: от 3 до {ID_CUSTOM_MAX} символов, латиница, цифры, _ и -."
            )
        if value.lower() in {t.lower() for t in taken}:
            raise HTTPException(status_code=400, detail="Такой ID уже занят.")
        return value
    for _ in range(50):
        candidate = generate_account_id()
        if candidate.lower() not in {t.lower() for t in taken}:
            return candidate
    return secrets.token_hex(6).upper()


# ==============================================================================
# ХРАНИЛИЩЕ (UPSTASH REDIS + ФАЙЛОВЫЙ ФОЛБЭК) И ПРОФИЛИ ПОЛЬЗОВАТЕЛЕЙ
# ==============================================================================

def _get_redis_config() -> Optional[Tuple[str, str]]:
    url = (
        os.environ.get("UPSTASH_REDIS_REST_URL")
        or os.environ.get("KV_REST_API_URL")
        or DEFAULT_UPSTASH_URL
    ).strip().rstrip("/")
    token = (
        os.environ.get("UPSTASH_REDIS_REST_TOKEN")
        or os.environ.get("KV_REST_API_TOKEN")
        or DEFAULT_UPSTASH_TOKEN
    ).strip()
    if url and token:
        return url, token
    return None


def _redis_get_json(key: str) -> Optional[Any]:
    cfg = _get_redis_config()
    if not cfg:
        return None
    url, token = cfg
    req = urllib.request.Request(
        f"{url}/get/{key}",
        headers={"Authorization": f"Bearer {token}"},
        method="GET"
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            raw = resp.read().decode("utf-8")
            payload = json.loads(raw) if raw else {}
            result = payload.get("result")
            if result is None:
                return None
            if isinstance(result, str):
                return json.loads(result)
            return result
    except Exception:
        return None


def _redis_set_json(key: str, value: Any) -> bool:
    cfg = _get_redis_config()
    if not cfg:
        return False
    url, token = cfg
    encoded_val = json.dumps(value, ensure_ascii=False)
    body = json.dumps(["SET", key, encoded_val], ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json"
        },
        method="POST"
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return 200 <= resp.status < 300
    except Exception:
        return False


def _default_data() -> Dict[str, Any]:
    return {
        "users": [],
        "accounts": [],
        "user_profiles": {},
        "whitelist": [],
        "blacklist": [],
        "parses_total": 0,
        "parse_history": [],
        "stage_history": {},
        "audit": [],
        "activity": []
    }


def _normalize_data(raw: Any) -> Dict[str, Any]:
    default_data = _default_data()
    if not isinstance(raw, dict):
        return default_data
    data = dict(raw)
    for key, val in default_data.items():
        if key not in data:
            data[key] = val

    # Совместимость со старыми данными
    if isinstance(data.get("profiles"), list) and data["profiles"]:
        up = data.setdefault("user_profiles", {})
        admin_list = up.setdefault(ADMIN_USERNAME, [])
        existing_ids = {p.get("id") for p in admin_list if isinstance(p, dict)}
        for p in data["profiles"]:
            if isinstance(p, dict) and p.get("id") not in existing_ids:
                admin_list.append(p)
        data["profiles"] = []

    # Всем существующим аккаунтам — ID и поля безопасности
    used = set()
    for u in data.get("users", []):
        if not isinstance(u, dict):
            continue
        acc_id = str(u.get("account_id") or "").strip()
        if not acc_id or acc_id.lower() in used:
            for _ in range(50):
                acc_id = generate_account_id()
                if acc_id.lower() not in used:
                    break
            u["account_id"] = acc_id
        used.add(acc_id.lower())
        u.setdefault("created_at", int(time.time()))
        u.setdefault("last_login_at", 0)
        u.setdefault("last_ip", "")
        u.setdefault("last_ua", "")
        u.setdefault("parses_count", 0)
        u.setdefault("banned", False)
        u.setdefault("ban_reason", "")
        u.setdefault("banned_at", 0)
        u.setdefault("banned_by", "")
        u.setdefault("parse_limit", 0)
        u.setdefault("notes", "")

    return data


def save_storage(data: Dict[str, Any]) -> None:
    normalized = _normalize_data(data)
    _redis_set_json(REDIS_STATE_KEY, normalized)
    try:
        DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
        temp_file = DATA_FILE.parent / f"data_{secrets.token_hex(6)}.json.tmp"
        with open(temp_file, "w", encoding="utf-8") as f:
            json.dump(normalized, f, ensure_ascii=False, indent=2)
        os.replace(temp_file, DATA_FILE)
    except Exception:
        pass


def init_storage() -> Dict[str, Any]:
    default_data = _default_data()
    redis_data = _redis_get_json(REDIS_STATE_KEY)
    if isinstance(redis_data, dict):
        return _normalize_data(redis_data)

    if not DATA_FILE.exists():
        try:
            save_storage(default_data)
        except Exception:
            pass
        return default_data
    try:
        with open(DATA_FILE, "r", encoding="utf-8") as f:
            raw = json.load(f)
        normalized = _normalize_data(raw)
        if _get_redis_config():
            _redis_set_json(REDIS_STATE_KEY, normalized)
        return normalized
    except Exception:
        return default_data


def get_user_profiles(data: Dict[str, Any], username: str) -> List[Dict[str, Any]]:
    up = data.setdefault("user_profiles", {})
    if username not in up or not isinstance(up[username], list):
        up[username] = []
    return up[username]


def find_user(data: Dict[str, Any], username: str) -> Optional[Dict[str, Any]]:
    low = username.lower()
    for u in data.get("users", []):
        if str(u.get("username", "")).lower() == low:
            return u
    return None


def push_audit(data: Dict[str, Any], action: str, actor: str, target: str = "", ip: str = "") -> None:
    log = data.setdefault("audit", [])
    log.append({
        "at": int(time.time()),
        "action": action,
        "actor": actor,
        "target": target,
        "ip": ip,
    })
    if len(log) > 400:
        del log[:-400]


def push_activity(data: Dict[str, Any], kind: str, text: str) -> None:
    act = data.setdefault("activity", [])
    act.append({"at": int(time.time()), "kind": kind, "text": text})
    if len(act) > 200:
        del act[:-200]


init_storage()


# ==============================================================================
# МОДЕЛИ ЗАПРОСОВ
# ==============================================================================

class LoginRequest(BaseModel):
    username: str
    password: str


class RegisterRequest(BaseModel):
    username: str
    password: str


class PasswordChangeRequest(BaseModel):
    old_password: str
    new_password: str


class AccountCreateRequest(BaseModel):
    token: str
    label: Optional[str] = ""


class ProfileCreateRequest(BaseModel):
    name: str
    channel_id: str
    role_id: str


class ListModifyRequest(BaseModel):
    list_type: str
    user_id: str


class ParseRequest(BaseModel):
    account_id: str
    profile_id: str


class WatchStartRequest(BaseModel):
    account_id: str
    profile_id: str
    interval: Optional[int] = None


class AdminUserUpdateRequest(BaseModel):
    account_id: Optional[str] = None
    role: Optional[str] = None
    new_password: Optional[str] = None
    banned: Optional[bool] = None
    ban_reason: Optional[str] = None
    parse_limit: Optional[int] = None
    notes: Optional[str] = None


# ==============================================================================
# АВТОРИЗАЦИЯ И ПРОВЕРКА ПРАВ
# ==============================================================================

def _restore_session_from_storage(token: str, request: Request) -> bool:
    """Поднять сессию из хранилища по cookie после перезапуска процесса."""
    try:
        data = init_storage()
    except Exception:
        return False
    ip = get_client_ip(request)
    ua = request.headers.get("user-agent", "")
    now = time.time()

    def _attach(username: str, role: str) -> bool:
        ACTIVE_SESSIONS[token] = {
            "username": username,
            "role": role,
            "ip": ip,
            "ua": ua[:180],
            "created": now,
            "last_seen": now,
            "exp": now + SESSION_TTL_SECONDS,
            "token": token,
        }
        return True

    if data.get("admin_session") and hmac.compare_digest(str(data["admin_session"]), token):
        return _attach(ADMIN_USERNAME, "admin")
    for u in data.get("users", []):
        stored = u.get("session_token")
        if stored and hmac.compare_digest(str(stored), token):
            if u.get("banned"):
                return False
            return _attach(u["username"], u.get("role", "user"))
    return False


def verify_session(
    request: Request,
    session_token: Optional[str] = Cookie(default=None, alias=SESSION_COOKIE_NAME)
) -> Dict[str, Any]:
    enforce_api_rate_limit(request)
    if not session_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Сессия не найдена (cookie не сохранился) — войдите снова"
        )
    if session_token not in ACTIVE_SESSIONS:
        # Сервер перезапустился (или это другой воркер) — восстанавливаем сессию
        # по сохранённому токену, чтобы пользователя не выкидывало на вход.
        restored = _restore_session_from_storage(session_token, request)
        if not restored:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Сессия истекла, войдите снова"
            )
    sess = ACTIVE_SESSIONS[session_token]
    if sess["exp"] < time.time():
        del ACTIVE_SESSIONS[session_token]
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Сессия истекла, войдите снова"
        )
    now = time.time()
    if now - float(sess.get("last_seen", 0)) > SESSION_TOUCH_SECONDS:
        sess["last_seen"] = now
        sess["exp"] = now + SESSION_TTL_SECONDS
    sess["token"] = session_token
    return sess


def require_active_user(sess: Dict[str, Any] = Depends(verify_session)) -> Dict[str, Any]:
    """Сессия + проверка, что пользователь существует и не забанен."""
    if sess.get("role") != "admin":
        user = find_user(init_storage(), sess["username"])
        if not user:
            raise HTTPException(status_code=401, detail="Аккаунт удалён.")
        if user.get("banned"):
            reason = str(user.get("ban_reason") or "").strip()
            raise HTTPException(status_code=403, detail="Аккаунт заблокирован" + (f": {reason}" if reason else "."))
    return sess


def require_admin(sess: Dict[str, Any] = Depends(verify_session)) -> Dict[str, Any]:
    if sess.get("role") != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Доступ разрешён только администратору"
        )
    return sess


def _issue_session(response: Response, username: str, role: str, ip: str, ua: str = "", secure_cookie: bool = False) -> str:
    token = secrets.token_urlsafe(32)
    now = time.time()
    ACTIVE_SESSIONS[token] = {
        "username": username,
        "role": role,
        "ip": ip,
        "ua": (ua or "")[:180],
        "created": now,
        "last_seen": now,
        "exp": now + SESSION_TTL_SECONDS,
    }
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        secure=bool(secure_cookie),
        max_age=SESSION_TTL_SECONDS,
        path="/",
    )
    return token


# ==============================================================================
# DISCORD REST + GATEWAY ПАРСЕР ТРИБУНЫ
# ==============================================================================
 
def _clean_discord_token(token: str) -> str:
    clean = "".join(str(token or "").split())
    if clean.lower().startswith("bot"):
        clean = clean[3:]
    return clean.strip()
 
 
def _discord_headers(token: str) -> Dict[str, str]:
    clean = _clean_discord_token(token)
    return {
        "Authorization": clean,
        "Content-Type": "application/json",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    }
 
 
async def check_discord_token(token: str) -> Dict[str, Any]:
    async with aiohttp.ClientSession() as session:
        async with session.get(f"{DISCORD_API_BASE}/users/@me", headers=_discord_headers(token), timeout=15) as resp:
            if resp.status == 200:
                user_data = await resp.json()
                display = user_data.get("global_name") or user_data.get("username") or "Unknown"
                tag = user_data.get("username", "")
                return {
                    "valid": True,
                    "user_id": str(user_data.get("id")),
                    "username": f"{display} (@{tag})" if display != tag else tag
                }
            return {"valid": False, "error": f"HTTP {resp.status}: Недействительный токен"}
 
 
def _upsert_voice_state(
    vs: Dict[str, Any],
    stage_channel_id: str,
    target_map: Dict[str, Dict[str, Any]]
) -> None:
    if not isinstance(vs, dict):
        return
    ch_id = str(vs.get("channel_id") or "").strip()
    uid = str(vs.get("user_id") or "").strip()
    if not uid or not uid.isdigit():
        return
    if ch_id == stage_channel_id:
        prev = target_map.get(uid, {})
        merged = {**prev, **{k: v for k, v in vs.items() if v is not None}}
        if "request_to_speak_timestamp" not in vs and prev.get("request_to_speak_timestamp"):
            merged["request_to_speak_timestamp"] = prev["request_to_speak_timestamp"]
        target_map[uid] = merged
    elif uid in target_map:
        del target_map[uid]
 
 
def _extract_voice_states(
    guild_obj: Dict[str, Any],
    stage_channel_id: str,
    target_map: Dict[str, Dict[str, Any]]
) -> None:
    for vs in guild_obj.get("voice_states", []) or []:
        _upsert_voice_state(vs, stage_channel_id, target_map)
 
 
def _extract_members(guild_obj: Dict[str, Any], target_map: Dict[str, Dict[str, Any]]) -> None:
    for m in guild_obj.get("members", []) or []:
        if not isinstance(m, dict):
            continue
        u = m.get("user") if isinstance(m.get("user"), dict) else {}
        uid = str(u.get("id") or m.get("user_id") or "").strip()
        if uid and uid.isdigit():
            prev = target_map.get(uid, {})
            merged_user = {**(prev.get("user") if isinstance(prev.get("user"), dict) else {}), **u}
            merged_user["id"] = uid
            merged = {**prev, **m, "user": merged_user}
            if "roles" not in m and "roles" in prev:
                merged["roles"] = prev["roles"]
            target_map[uid] = merged
 
 
def _is_hand_raised(vs: Dict[str, Any]) -> bool:
    rts = vs.get("request_to_speak_timestamp")
    if rts is not None and str(rts).strip() != "":
        return True
    return bool(vs.get("request_to_speak"))
 
 
async def _fetch_member_rest(
    session: aiohttp.ClientSession,
    guild_id: str,
    uid: str,
    headers: Dict[str, str]
) -> Optional[Dict[str, Any]]:
    for attempt in range(2):
        try:
            async with session.get(
                f"{DISCORD_API_BASE}/guilds/{guild_id}/members/{uid}",
                headers=headers,
                timeout=10
            ) as m_resp:
                if m_resp.status == 200:
                    return await m_resp.json()
                if m_resp.status == 429:
                    retry_after = 1.0
                    try:
                        body = await m_resp.json()
                        retry_after = float(body.get("retry_after", 1.0))
                    except Exception:
                        pass
                    await asyncio.sleep(min(retry_after, 3.0))
                    continue
                return None
        except Exception:
            if attempt == 0:
                await asyncio.sleep(0.25)
    return None
 
 
async def parse_stage_channel(
    token: str,
    stage_channel_id: str,
    target_role_id: str,
    whitelist: List[str],
    blacklist: List[str]
) -> Dict[str, Any]:
    clean_token = _clean_discord_token(token)
    if not clean_token:
        raise ValueError("Токен слота пустой.")
 
    stage_channel_id = "".join(str(stage_channel_id or "").split())
    target_role_id = "".join(str(target_role_id or "").split())
    whitelist_set = {"".join(str(x or "").split()) for x in whitelist if "".join(str(x or "").split())}
    blacklist_set = {"".join(str(x or "").split()) for x in blacklist if "".join(str(x or "").split())}
    headers = _discord_headers(clean_token)
 
    voice_states_map: Dict[str, Dict[str, Any]] = {}
    members_map: Dict[str, Dict[str, Any]] = {}
 
    conn = aiohttp.TCPConnector(limit=16, ttl_dns_cache=300)
    async with aiohttp.ClientSession(connector=conn) as session:
        async with session.get(f"{DISCORD_API_BASE}/channels/{stage_channel_id}", headers=headers, timeout=12) as resp:
            if resp.status == 401:
                raise ValueError("Токен слота недействителен или устарел (401).")
            if resp.status == 403:
                raise ValueError("Нет доступа к каналу трибуны (403).")
            if resp.status == 404:
                raise ValueError("Канал трибуны не найден (404).")
            if resp.status != 200:
                raise ValueError(f"Ошибка Discord API при чтении канала: HTTP {resp.status}")
 
            channel_info = await resp.json()
            ch_type = channel_info.get("type")
            if ch_type not in (13, 2, 5, 0):
                raise ValueError(f"Указанный канал не поддерживается для парсинга (type={ch_type}).")
 
            guild_id = "".join(str(channel_info.get("guild_id") or "").split())
            if not guild_id:
                raise ValueError("Не удалось определить ID сервера для указанного канала.")
            channel_name = str(channel_info.get("name") or "Stage Channel").strip()
 
        guild_name = "Discord Server"
        try:
            async with session.get(f"{DISCORD_API_BASE}/guilds/{guild_id}", headers=headers, timeout=10) as g_resp:
                if g_resp.status == 200:
                    g_json = await g_resp.json()
                    guild_name = str(g_json.get("name") or guild_name).strip()
        except Exception:
            pass
 
        try:
            async with session.get(f"{DISCORD_API_BASE}/stage-instances/{stage_channel_id}", headers=headers, timeout=8) as s_resp:
                if s_resp.status == 200:
                    s_data = await s_resp.json()
                    if isinstance(s_data, dict) and s_data.get("topic"):
                        topic_str = str(s_data.get("topic")).strip()
                        if topic_str and f"({topic_str})" not in channel_name:
                            channel_name = f"{channel_name} ({topic_str})"
        except Exception:
            pass
 
        try:
            async with session.get(f"{DISCORD_API_BASE}/channels/{stage_channel_id}/voice-states", headers=headers, timeout=8) as vs_resp:
                if vs_resp.status == 200:
                    vs_list = await vs_resp.json()
                    if isinstance(vs_list, list):
                        for item in vs_list:
                            _upsert_voice_state(item, stage_channel_id, voice_states_map)
                            if isinstance(item, dict) and isinstance(item.get("member"), dict):
                                m_obj = dict(item["member"])
                                if "user" not in m_obj and item.get("user_id"):
                                    m_obj["user"] = {"id": str(item["user_id"]).strip()}
                                _extract_members({"members": [m_obj]}, members_map)
        except Exception:
            pass
 
    gateway_error: Optional[str] = None
    events_seen: List[str] = []
 
    try:
        async with websockets.connect(
            DISCORD_GATEWAY_URL,
            max_size=None,
            open_timeout=15,
            ping_interval=None
        ) as ws:
            hello_raw = await asyncio.wait_for(ws.recv(), timeout=12)
            hello_data = json.loads(hello_raw)
            if hello_data.get("op") != 10:
                raise ValueError("Некорректный HELLO от Discord Gateway.")
 
            heartbeat_interval_ms = (hello_data.get("d") or {}).get("heartbeat_interval", 41250)
            heartbeat_sec = max(8.0, min(45.0, heartbeat_interval_ms / 1000.0))
            stop_hb = asyncio.Event()
            last_seq: Optional[int] = None
 
            async def heartbeat_loop():
                await asyncio.sleep(min(1.5, heartbeat_sec * 0.25))
                while not stop_hb.is_set():
                    try:
                        await ws.send(json.dumps({"op": 1, "d": last_seq}))
                    except Exception:
                        break
                    try:
                        await asyncio.wait_for(stop_hb.wait(), timeout=heartbeat_sec)
                    except asyncio.TimeoutError:
                        continue
 
            hb_task = asyncio.create_task(heartbeat_loop())
 
            identify_payload = {
                "op": 2,
                "d": {
                    "token": clean_token,
                    "properties": {
                        "os": "Windows",
                        "browser": "Chrome",
                        "device": ""
                    },
                    "presence": {
                        "status": "online",
                        "since": 0,
                        "activities": [],
                        "afk": False
                    },
                    "compress": False
                }
            }
            await ws.send(json.dumps(identify_payload))
 
            guild_found = False
            sub_sent = False
            sub_sent_at: Optional[float] = None
            members_requested_ids: set = set()
            last_voice_update_at: float = 0.0
            start_ts = time.time()
 
            async def send_subscriptions(force: bool = False):
                nonlocal sub_sent, sub_sent_at
                if sub_sent and not force:
                    return
                sub_sent = True
                if sub_sent_at is None:
                    sub_sent_at = time.time()
                try:
                    await ws.send(json.dumps({
                        "op": 14,
                        "d": {
                            "guild_id": guild_id,
                            "typing": False,
                            "activities": False,
                            "threads": False,
                            "guild_subscriptions": True
                        }
                    }))
                except Exception:
                    pass
                try:
                    await ws.send(json.dumps({
                        "op": 4,
                        "d": {
                            "guild_id": guild_id,
                            "channel_id": stage_channel_id,
                            "self_mute": True,
                            "self_deaf": True,
                            "self_video": False
                        }
                    }))
                except Exception:
                    pass
 
            async def request_missing_members():
                missing = [
                    uid for uid in voice_states_map
                    if uid not in members_map and uid not in members_requested_ids
                ]
                if missing:
                    batch = missing[:100]
                    members_requested_ids.update(batch)
                    try:
                        await ws.send(json.dumps({
                            "op": 8,
                            "d": {
                                "guild_id": guild_id,
                                "user_ids": batch,
                                "presences": False
                            }
                        }))
                    except Exception:
                        pass
 
            try:
                while time.time() - start_ts < 14:
                    now = time.time()
                    if not sub_sent and (now - start_ts >= 0.35):
                        await send_subscriptions()
 
                    try:
                        raw_msg = await asyncio.wait_for(ws.recv(), timeout=1.0)
                    except asyncio.TimeoutError:
                        await request_missing_members()
                        if sub_sent_at and (now - sub_sent_at >= 3.2):
                            recent_activity = (last_voice_update_at > 0 and (now - last_voice_update_at) < 1.8)
                            all_members_ready = all(
                                (uid in members_map and "roles" in members_map[uid])
                                for uid in voice_states_map
                            )
                            if not recent_activity and (not voice_states_map or all_members_ready or (now - sub_sent_at >= 6.0)):
                                break
                        continue
 
                    payload = json.loads(raw_msg)
                    if payload.get("s") is not None:
                        last_seq = payload.get("s")
                    op = payload.get("op")
                    event_type = payload.get("t")
                    data = payload.get("d")
 
                    if event_type and len(events_seen) < 12 and event_type not in events_seen:
                        events_seen.append(str(event_type))
 
                    if op == 11:
                        continue
                    if op == 9:
                        gateway_error = "Gateway отклонил сессию (Invalid Session op 9)."
                        break
                    if op == 7:
                        gateway_error = "Gateway запросил переподключение (Reconnect op 7)."
                        break
 
                    if event_type == "READY" and isinstance(data, dict):
                        for g in data.get("guilds", []) or []:
                            if isinstance(g, dict) and str(g.get("id") or "").strip() == guild_id:
                                guild_found = True
                                guild_name = str(g.get("name") or (g.get("properties") or {}).get("name") or guild_name).strip()
                                _extract_voice_states(g, stage_channel_id, voice_states_map)
                                _extract_members(g, members_map)
                                if voice_states_map:
                                    last_voice_update_at = time.time()
                        await send_subscriptions(force=True)
                        await request_missing_members()
 
                    elif event_type == "GUILD_CREATE" and isinstance(data, dict):
                        if str(data.get("id") or "").strip() == guild_id:
                            guild_found = True
                            guild_name = str(data.get("name") or (data.get("properties") or {}).get("name") or guild_name).strip()
                            _extract_voice_states(data, stage_channel_id, voice_states_map)
                            _extract_members(data, members_map)
                            if voice_states_map:
                                last_voice_update_at = time.time()
                            await send_subscriptions(force=True)
                            await request_missing_members()
 
                    elif event_type == "VOICE_STATE_UPDATE" and isinstance(data, dict):
                        if str(data.get("guild_id") or "").strip() == guild_id:
                            guild_found = True
                            uid = str(data.get("user_id") or "").strip()
                            if uid:
                                last_voice_update_at = time.time()
                                _upsert_voice_state(data, stage_channel_id, voice_states_map)
                                if isinstance(data.get("member"), dict):
                                    m_obj = dict(data["member"])
                                    if "user" not in m_obj:
                                        m_obj["user"] = {"id": uid}
                                    _extract_members({"members": [m_obj]}, members_map)
                                await request_missing_members()
 
                    elif event_type == "GUILD_MEMBERS_CHUNK" and isinstance(data, dict):
                        if str(data.get("guild_id") or "").strip() == guild_id:
                            _extract_members(data, members_map)
 
                    elif event_type == "GUILD_SYNC" and isinstance(data, dict):
                        if str(data.get("id") or "").strip() == guild_id:
                            _extract_members(data, members_map)
 
                    elif event_type in ("STAGE_INSTANCE_CREATE", "STAGE_INSTANCE_UPDATE") and isinstance(data, dict):
                        if str(data.get("channel_id") or "").strip() == stage_channel_id and data.get("topic"):
                            topic_str = str(data.get("topic")).strip()
                            if topic_str and f"({topic_str})" not in channel_name:
                                channel_name = f"{channel_name} ({topic_str})"
 
                    if sub_sent_at and (time.time() - sub_sent_at >= 3.2):
                        recent_activity = (last_voice_update_at > 0 and (time.time() - last_voice_update_at) < 1.8)
                        all_members_ready = all(
                            (uid in members_map and "roles" in members_map[uid])
                            for uid in voice_states_map
                        )
                        if not recent_activity and (not voice_states_map or all_members_ready or (time.time() - sub_sent_at >= 6.0)):
                            break
            finally:
                if sub_sent:
                    try:
                        await ws.send(json.dumps({
                            "op": 4,
                            "d": {
                                "guild_id": guild_id,
                                "channel_id": None,
                                "self_mute": True,
                                "self_deaf": True,
                                "self_video": False
                            }
                        }))
                        await asyncio.sleep(0.15)
                    except Exception:
                        pass
                stop_hb.set()
                hb_task.cancel()
                try:
                    await hb_task
                except asyncio.CancelledError:
                    pass
 
            if not guild_found and not voice_states_map and gateway_error:
                raise ValueError(gateway_error)
 
    except websockets.exceptions.WebSocketException as e:
        raise ValueError(f"Ошибка WebSocket-подключения к Discord Gateway: {e}")
 
    missing_uids: List[str] = []
    for uid in voice_states_map.keys():
        if uid in blacklist_set:
            continue
        member_entry = members_map.get(uid)
        has_roles = isinstance(member_entry, dict) and isinstance(member_entry.get("roles"), list)
        has_user = (
            isinstance(member_entry, dict)
            and isinstance(member_entry.get("user"), dict)
            and bool(member_entry["user"].get("username") or member_entry["user"].get("global_name"))
        )
        if not has_roles or not has_user:
            missing_uids.append(uid)
 
    if missing_uids:
        sem = asyncio.Semaphore(6)
        async with aiohttp.ClientSession() as session:
            async def _load_one(target_uid: str):
                async with sem:
                    fetched = await _fetch_member_rest(session, guild_id, target_uid, headers)
                    if isinstance(fetched, dict):
                        _extract_members({"members": [fetched]}, members_map)
 
            await asyncio.gather(*(_load_one(u) for u in missing_uids[:100]))
 
    with_role_lines: List[str] = []
    whitelist_lines: List[str] = []
    raised_hand_lines: List[str] = []
 
    for uid, vs in voice_states_map.items():
        if uid in blacklist_set:
            continue
 
        member = members_map.get(uid, {})
        user = member.get("user") if isinstance(member.get("user"), dict) else {}
        roles = [str(r).strip() for r in (member.get("roles") or [])]
 
        has_role = bool(target_role_id) and (target_role_id in roles)
        in_wl = uid in whitelist_set
 
        if not has_role and not in_wl:
            continue
 
        nickname = (
            member.get("nick")
            or user.get("global_name")
            or user.get("username")
            or f"User_{uid}"
        )
        entry = f"{nickname} — <@{uid}>"
 
        if has_role:
            with_role_lines.append(entry)
        elif in_wl:
            whitelist_lines.append(entry)
 
        if _is_hand_raised(vs):
            raised_hand_lines.append(entry)
 
    lines = [
        "1. Люди с ролью:",
        *(with_role_lines if with_role_lines else ["— Нет участников"]),
        "",
        "2. White List:",
        *(whitelist_lines if whitelist_lines else ["— Нет участников"]),
        "",
        "3. Люди с ролями и с White List с поднятой рукой на трибуне:",
        *(raised_hand_lines if raised_hand_lines else ["— Нет участников"]),
    ]
 
    if not voice_states_map:
        diag = ", ".join(events_seen) if events_seen else "нет событий"
        channel_display = f"{channel_name} [GW: {diag}]"
    else:
        channel_display = channel_name
 
    return {
        "guild_name": guild_name,
        "channel_name": channel_display,
        "total_in_stage": len(voice_states_map),
        "count_role": len(with_role_lines),
        "count_whitelist": len(whitelist_lines),
        "count_raised_hand": len(raised_hand_lines),
        "members": [str(k).strip() for k in voice_states_map.keys() if str(k).strip()],
        "formatted_text": "\n".join(lines)
    }



# ==============================================================================
# API МАРШРУТЫ: РЕГИСТРАЦИЯ / ВХОД / ПРОФИЛЬ
# ==============================================================================

@app.post("/api/register")
async def api_register(payload: RegisterRequest, request: Request, response: Response):
    ip = get_client_ip(request)
    check_auth_guard(ip)
    check_register_limit(ip)

    username = payload.username.strip()
    password = payload.password

    if not LOGIN_RE.match(username):
        record_failed_auth(ip)
        raise HTTPException(
            status_code=400,
            detail="Логин: 3–32 символа, латинские буквы, цифры, _ . -"
        )
    if username.lower() == ADMIN_USERNAME.lower():
        record_failed_auth(ip)
        raise HTTPException(status_code=400, detail="Этот логин зарезервирован.")

    problems = password_problems(password, username)
    if problems:
        record_failed_auth(ip)
        raise HTTPException(status_code=400, detail="Пароль должен быть: " + "; ".join(problems) + ".")

    data = init_storage()
    if find_user(data, username):
        record_failed_auth(ip)
        raise HTTPException(status_code=400, detail="Пользователь с таким логином уже зарегистрирован.")

    now = int(time.time())
    account_id = ensure_unique_id(data)
    new_user = {
        "id": secrets.token_hex(8),
        "account_id": account_id,
        "username": username,
        "password_hash": hash_password(password),
        "role": "user",
        "created_at": now,
        "last_login_at": now,
        "last_ip": ip,
        "last_ua": (request.headers.get("user-agent") or "")[:180],
        "parses_count": 0,
    }
    data["users"].append(new_user)
    get_user_profiles(data, username)
    push_audit(data, "register", username, account_id, ip)
    push_activity(data, "user", f"Новая регистрация: {username} ({account_id})")
    save_storage(data)

    REGISTRATIONS[ip].append(time.time())
    token = _issue_session(response, username=username, role="user", ip=ip,
                           ua=request.headers.get("user-agent", ""), secure_cookie=is_https(request))
    new_user["session_token"] = token
    save_storage(data)
    return {
        "status": "ok",
        "username": username,
        "role": "user",
        "account_id": account_id,
    }


@app.post("/api/login")
async def api_login(payload: LoginRequest, request: Request, response: Response):
    ip = get_client_ip(request)
    check_auth_guard(ip)

    username = payload.username.strip()
    password = payload.password
    ua = request.headers.get("user-agent", "")

    if username == ADMIN_USERNAME and hmac.compare_digest(password, ADMIN_PASSWORD):
        token = _issue_session(response, username=ADMIN_USERNAME, role="admin", ip=ip, ua=ua,
                               secure_cookie=is_https(request))
        data_admin = init_storage()
        data_admin["admin_session"] = token
        save_storage(data_admin)
        return {"status": "ok", "username": ADMIN_USERNAME, "role": "admin", "account_id": "ADMIN"}

    data = init_storage()
    user = find_user(data, username)
    if user and user.get("banned"):
        push_audit(data, "login_banned", username, str(user.get("account_id", "")), ip)
        reason = str(user.get("ban_reason") or "").strip()
        raise HTTPException(status_code=403, detail="Аккаунт заблокирован" + (f": {reason}" if reason else "."))

    if user and verify_password(password, str(user.get("password_hash", ""))):
        # Автомиграция старого хэша на новый формат
        if not str(user.get("password_hash", "")).startswith("pbkdf2_sha256$"):
            user["password_hash"] = hash_password(password)
        user["last_login_at"] = int(time.time())
        user["last_ip"] = ip
        user["last_ua"] = ua[:180]
        save_storage(data)
        token = _issue_session(response, username=user["username"], role=user.get("role", "user"),
                               ip=ip, ua=ua, secure_cookie=is_https(request))
        user["session_token"] = token
        save_storage(data)
        return {
            "status": "ok",
            "username": user["username"],
            "role": user.get("role", "user"),
            "account_id": user.get("account_id", ""),
        }

    record_failed_auth(ip)
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Неверный логин или пароль.")


@app.post("/api/session")
async def api_restore_session(
    request: Request,
    response: Response,
    session_token: Optional[str] = Cookie(default=None, alias=SESSION_COOKIE_NAME)
):
    """Проверка/восстановление сессии по cookie (без пароля).

    Нужна, когда процесс сервера перезапустился: cookie у браузера есть,
    но в памяти сервера токена уже нет. Учётные данные не нужны —
    только существующий валидный cookie.
    """
    enforce_api_rate_limit(request)
    ip = get_client_ip(request)
    ua = request.headers.get("user-agent", "")

    if session_token and session_token in ACTIVE_SESSIONS:
        sess = ACTIVE_SESSIONS[session_token]
        if sess["exp"] >= time.time():
            sess["last_seen"] = time.time()
            sess["exp"] = time.time() + SESSION_TTL_SECONDS
            return {"status": "ok", "username": sess["username"], "role": sess.get("role", "user")}
        del ACTIVE_SESSIONS[session_token]

    if not session_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Нет cookie сессии")

    if not _restore_session_from_storage(session_token, request):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Сессия недействительна")
    sess = ACTIVE_SESSIONS[session_token]
    return {"status": "ok", "username": sess["username"], "role": sess.get("role", "user")}


@app.post("/api/logout")
async def api_logout(response: Response, session_token: Optional[str] = Cookie(default=None, alias=SESSION_COOKIE_NAME)):
    if session_token and session_token in ACTIVE_SESSIONS:
        del ACTIVE_SESSIONS[session_token]
    if session_token:
        data = init_storage()
        changed = False
        if data.get("admin_session") == session_token:
            data["admin_session"] = ""
            changed = True
        for u in data.get("users", []):
            if u.get("session_token") == session_token:
                u["session_token"] = ""
                changed = True
        if changed:
            save_storage(data)
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return {"status": "ok"}


@app.post("/api/me/password")
async def api_change_password(
    payload: PasswordChangeRequest,
    request: Request,
    sess: Dict[str, Any] = Depends(verify_session)
):
    data = init_storage()
    user = find_user(data, sess["username"])
    if not user:
        raise HTTPException(status_code=400, detail="Для этого аккаунта смена пароля недоступна.")

    ip = get_client_ip(request)
    check_auth_guard(ip)
    if not verify_password(payload.old_password, str(user.get("password_hash", ""))):
        record_failed_auth(ip)
        raise HTTPException(status_code=400, detail="Текущий пароль неверный.")

    problems = password_problems(payload.new_password, user["username"])
    if problems:
        raise HTTPException(status_code=400, detail="Новый пароль должен быть: " + "; ".join(problems) + ".")
    if hmac.compare_digest(payload.old_password, payload.new_password):
        raise HTTPException(status_code=400, detail="Новый пароль совпадает с текущим.")

    user["password_hash"] = hash_password(payload.new_password)
    push_audit(data, "password_change", user["username"], user.get("account_id", ""), ip)
    save_storage(data)

    # Все прочие сессии этого пользователя — закрыть
    for token, s in list(ACTIVE_SESSIONS.items()):
        if s.get("username") == user["username"] and token != sess.get("token"):
            del ACTIVE_SESSIONS[token]
    return {"status": "ok"}


@app.get("/api/me/sessions")
async def api_my_sessions(request: Request, sess: Dict[str, Any] = Depends(verify_session)):
    now = time.time()
    out = []
    for token, s in ACTIVE_SESSIONS.items():
        if s.get("username") != sess["username"]:
            continue
        if s.get("exp", 0) <= now:
            continue
        out.append({
            "current": token == sess.get("token"),
            "ip": s.get("ip", "—"),
            "ua": s.get("ua", ""),
            "created": s.get("created", 0),
            "last_seen": s.get("last_seen", 0),
        })
    out.sort(key=lambda x: x["last_seen"], reverse=True)
    return {"sessions": out}


@app.get("/api/state")
async def api_get_state(sess: Dict[str, Any] = Depends(verify_session)):
    data = init_storage()
    is_admin = sess.get("role") == "admin"
    username = sess["username"]

    slots: List[Dict[str, Any]] = []
    for idx, acc in enumerate(data["accounts"], start=1):
        st = acc.get("status", "valid")
        slots.append({
            "id": acc["id"],
            "slot_number": idx,
            "active": st == "valid",
            "status": st
        })

    admin_accounts: List[Dict[str, Any]] = []
    if is_admin:
        for idx, acc in enumerate(data["accounts"], start=1):
            raw_tok = acc.get("token", "")
            masked = f"{raw_tok[:10]}…{raw_tok[-4:]}" if len(raw_tok) > 20 else "•••"
            admin_accounts.append({
                "id": acc["id"],
                "slot_number": idx,
                "label": acc.get("label", ""),
                "username": acc.get("username", "Неизвестно"),
                "user_id": acc.get("user_id", ""),
                "status": acc.get("status", "valid"),
                "masked_token": masked
            })

    my_profiles = get_user_profiles(data, username)
    me = find_user(data, username) if not is_admin else None
    if is_admin:
        me = {
            "username": ADMIN_USERNAME,
            "account_id": "ADMIN",
            "role": "admin",
            "created_at": 0,
            "last_login_at": 0,
            "parses_count": data.get("parses_total", 0),
        }

    return {
        "current_user": {
            "username": username,
            "role": sess["role"],
            "account_id": (me or {}).get("account_id", ""),
            "created_at": (me or {}).get("created_at", 0),
            "last_login_at": (me or {}).get("last_login_at", 0),
            "parses_count": (me or {}).get("parses_count", 0),
            "ip": sess.get("ip", "—"),
        },
        "slots": slots,
        "accounts": admin_accounts,
        "profiles": my_profiles,
        "whitelist": data["whitelist"],
        "blacklist": data["blacklist"],
    }


# ==============================================================================
# АДМИН: ПОЛЬЗОВАТЕЛИ, СТАТИСТИКА, ТОКЕНЫ
# ==============================================================================

@app.get("/api/admin/users")
async def api_admin_users(_: Dict[str, Any] = Depends(require_admin)):
    data = init_storage()
    now = time.time()
    up_map = data.get("user_profiles", {})
    sessions_by_user: Dict[str, int] = defaultdict(int)
    for s in ACTIVE_SESSIONS.values():
        if s.get("exp", 0) > now:
            sessions_by_user[s.get("username", "")] += 1

    users = []
    for u in data.get("users", []):
        uname = u.get("username", "")
        users.append({
            "username": uname,
            "account_id": u.get("account_id", ""),
            "role": u.get("role", "user"),
            "created_at": u.get("created_at", 0),
            "last_login_at": u.get("last_login_at", 0),
            "last_ip": u.get("last_ip", ""),
            "last_ua": u.get("last_ua", ""),
            "parses_count": u.get("parses_count", 0),
            "banned": bool(u.get("banned")),
            "ban_reason": u.get("ban_reason", ""),
            "parse_limit": u.get("parse_limit", 0),
            "last_parse_at": u.get("last_parse_at", 0),
            "profiles_count": len(up_map.get(uname, [])) if isinstance(up_map.get(uname), list) else 0,
            "sessions": sessions_by_user.get(uname, 0),
        })
    users.sort(key=lambda x: x["created_at"], reverse=True)
    return {"users": users, "admin_username": ADMIN_USERNAME}


@app.patch("/api/admin/users/{username}")
async def api_admin_update_user(
    username: str,
    payload: AdminUserUpdateRequest,
    request: Request,
    admin: Dict[str, Any] = Depends(require_admin)
):
    data = init_storage()
    user = find_user(data, username)
    if not user:
        raise HTTPException(status_code=404, detail="Пользователь не найден.")
    ip = get_client_ip(request)
    changes: List[str] = []

    if payload.account_id is not None:
        new_id = ensure_unique_id(data, payload.account_id)
        user["account_id"] = new_id
        changes.append(f"ID → {new_id}")

    if payload.role is not None:
        role = payload.role.strip().lower()
        if role not in ("user", "admin"):
            raise HTTPException(status_code=400, detail="Роль: только user или admin.")
        user["role"] = role
        changes.append(f"роль → {role}")

    if payload.new_password:
        problems = password_problems(payload.new_password, user["username"])
        if problems:
            raise HTTPException(status_code=400, detail="Пароль должен быть: " + "; ".join(problems) + ".")
        user["password_hash"] = hash_password(payload.new_password)
        changes.append("пароль сброшен")
        for token, s in list(ACTIVE_SESSIONS.items()):
            if s.get("username") == user["username"]:
                del ACTIVE_SESSIONS[token]

    if payload.banned is not None:
        user["banned"] = bool(payload.banned)
        if payload.banned:
            user["banned_at"] = int(time.time())
            user["banned_by"] = admin["username"]
            if payload.ban_reason is not None:
                user["ban_reason"] = payload.ban_reason[:200]
            for token, ses in list(ACTIVE_SESSIONS.items()):
                if str(ses.get("username", "")).lower() == str(user["username"]).lower():
                    del ACTIVE_SESSIONS[token]
            changes.append("забанен")
        else:
            user["ban_reason"] = ""
            user["banned_at"] = 0
            user["banned_by"] = ""
            changes.append("разбанен")
        push_activity(data, "ban" if payload.banned else "unban",
                      f"{admin['username']} {'забанил' if payload.banned else 'разбанил'} {user['username']}")

    if payload.ban_reason is not None and payload.banned is None:
        user["ban_reason"] = payload.ban_reason[:200]
        changes.append("причина бана обновлена")

    if payload.parse_limit is not None:
        try:
            lim = int(payload.parse_limit)
        except Exception:
            raise HTTPException(status_code=400, detail="Лимит парсингов должен быть числом.")
        user["parse_limit"] = max(0, min(lim, 100000))
        changes.append(f"лимит парсингов → {user['parse_limit'] or 'без лимита'}")

    if payload.notes is not None:
        user["notes"] = payload.notes[:1000]
        changes.append("заметка сохранена")

    push_audit(data, "admin_edit_user", admin["username"], user["username"], ip)
    save_storage(data)
    return {"status": "ok", "changes": changes}


@app.delete("/api/admin/user/{username}/sessions")
async def api_admin_kick_sessions(username: str, request: Request,
                                  admin: Dict[str, Any] = Depends(require_admin)):
    closed = 0
    for token, ses in list(ACTIVE_SESSIONS.items()):
        if str(ses.get("username", "")).lower() == username.lower():
            del ACTIVE_SESSIONS[token]
            closed += 1
    data = init_storage()
    user = find_user(data, username)
    if user:
        user["session_token"] = ""
        save_storage(data)
    push_audit(data, "kick_sessions", admin["username"], username, get_client_ip(request))
    save_storage(data)
    return {"status": "ok", "closed": closed}


@app.get("/api/admin/user/{username}")
async def api_admin_user_card(username: str, _: Dict[str, Any] = Depends(require_admin)):
    data = init_storage()
    user = find_user(data, username)
    now = time.time()
    sessions = [
        {"ip": s.get("ip"), "ua": s.get("ua"), "created": s.get("created"), "last_seen": s.get("last_seen")}
        for s in ACTIVE_SESSIONS.values()
        if s.get("username", "").lower() == username.lower() and s.get("exp", 0) > now
    ]
    profiles = data.get("user_profiles", {}).get(username, [])
    audit = [a for a in data.get("audit", []) if a.get("target", "").lower() == username.lower()][-20:]
    if not user:
        raise HTTPException(status_code=404, detail="Пользователь не найден.")
    return {
        "username": user.get("username"),
        "account_id": user.get("account_id"),
        "role": user.get("role"),
        "created_at": user.get("created_at", 0),
        "last_login_at": user.get("last_login_at", 0),
        "last_ip": user.get("last_ip", ""),
        "last_ua": user.get("last_ua", ""),
        "parses_count": user.get("parses_count", 0),
        "banned": bool(user.get("banned")),
        "ban_reason": user.get("ban_reason", ""),
        "banned_at": user.get("banned_at", 0),
        "banned_by": user.get("banned_by", ""),
        "parse_limit": user.get("parse_limit", 0),
        "notes": user.get("notes", ""),
        "last_parse_at": user.get("last_parse_at", 0),
        "sessions": sessions,
        "profiles": profiles,
        "audit": audit,
    }


@app.get("/api/admin/stats")
async def api_admin_stats(_: Dict[str, Any] = Depends(require_admin)):
    data = init_storage()
    now = time.time()
    active_sessions = [s for s in ACTIVE_SESSIONS.values() if s.get("exp", 0) > now]

    accounts = data.get("accounts", [])
    valid_tokens = sum(1 for a in accounts if a.get("status") == "valid")
    invalid_tokens = sum(1 for a in accounts if a.get("status") != "valid")

    up_map = data.get("user_profiles", {})
    total_profiles = sum(len(v) for v in up_map.values() if isinstance(v, list))
    parses_total = data.get("parses_total", 0)

    return {
        "registered_users_count": len(data.get("users", [])),
        "active_sessions_count": len(active_sessions),
        "tokens_total": len(accounts),
        "tokens_valid": valid_tokens,
        "tokens_invalid": invalid_tokens,
        "profiles_count": total_profiles,
        "whitelist_count": len(data.get("whitelist", [])),
        "blacklist_count": len(data.get("blacklist", [])),
        "parses_total": parses_total,
        "blocked_ips_count": sum(1 for exp in BLOCKED_IPS.values() if exp > now),
        "activity": list(reversed(data.get("activity", [])[-25:])),
        "audit": list(reversed(data.get("audit", [])[-25:])),
    }


@app.post("/api/admin/verify-all")
async def api_admin_verify_all(_: Dict[str, Any] = Depends(require_admin)):
    data = init_storage()
    valid_cnt = 0
    invalid_cnt = 0
    for acc in data["accounts"]:
        res = await check_discord_token(acc["token"])
        if res["valid"]:
            acc["status"] = "valid"
            acc["username"] = res["username"]
            acc["user_id"] = res["user_id"]
            valid_cnt += 1
        else:
            acc["status"] = "invalid"
            invalid_cnt += 1
        await asyncio.sleep(0.15)
    save_storage(data)
    return {"status": "ok", "valid": valid_cnt, "invalid": invalid_cnt}


@app.post("/api/accounts")
async def api_add_account(payload: AccountCreateRequest, _: Dict[str, Any] = Depends(require_admin)):
    clean_token = _clean_discord_token(payload.token)
    if not clean_token:
        raise HTTPException(status_code=400, detail="Токен не может быть пустым.")

    check_res = await check_discord_token(clean_token)
    if not check_res["valid"]:
        raise HTTPException(status_code=400, detail=check_res["error"])

    data = init_storage()
    if any(_clean_discord_token(a["token"]) == clean_token for a in data["accounts"]):
        raise HTTPException(status_code=400, detail="Этот токен уже добавлен.")

    new_acc = {
        "id": secrets.token_hex(6),
        "token": clean_token,
        "label": (payload.label or "").strip() or check_res["username"],
        "username": check_res["username"],
        "user_id": check_res["user_id"],
        "status": "valid"
    }
    data["accounts"].append(new_acc)
    save_storage(data)
    return {"status": "ok"}


@app.post("/api/accounts/{account_id}/verify")
async def api_verify_account(account_id: str, _: Dict[str, Any] = Depends(require_admin)):
    data = init_storage()
    acc = next((a for a in data["accounts"] if a["id"] == account_id), None)
    if not acc:
        raise HTTPException(status_code=404, detail="Слот не найден.")
    res = await check_discord_token(acc["token"])
    if res["valid"]:
        acc["status"] = "valid"
        acc["username"] = res["username"]
        acc["user_id"] = res["user_id"]
    else:
        acc["status"] = "invalid"
    save_storage(data)
    return {"valid": res["valid"], "error": res.get("error", "")}


@app.delete("/api/accounts/{account_id}")
async def api_delete_account(account_id: str, _: Dict[str, Any] = Depends(require_admin)):
    data = init_storage()
    data["accounts"] = [a for a in data["accounts"] if a["id"] != account_id]
    save_storage(data)
    return {"status": "ok"}


# ==============================================================================
# ПРОФИЛИ ТРИБУН, СПИСКИ, ПАРСИНГ
# ==============================================================================

@app.post("/api/profiles")
async def api_add_profile(payload: ProfileCreateRequest, sess: Dict[str, Any] = Depends(verify_session)):
    name = payload.name.strip()
    channel_id = "".join(payload.channel_id.split())
    role_id = "".join(payload.role_id.split())
    if not name or not channel_id.isdigit() or not role_id.isdigit():
        raise HTTPException(status_code=400, detail="Укажите название и числовые ID трибуны и роли.")

    data = init_storage()
    my_profiles = get_user_profiles(data, sess["username"])
    my_profiles.append({
        "id": secrets.token_hex(6),
        "name": name[:64],
        "channel_id": channel_id,
        "role_id": role_id
    })
    save_storage(data)
    return {"status": "ok"}


@app.delete("/api/profiles/{profile_id}")
async def api_delete_profile(profile_id: str, sess: Dict[str, Any] = Depends(verify_session)):
    data = init_storage()
    my_profiles = get_user_profiles(data, sess["username"])
    data["user_profiles"][sess["username"]] = [p for p in my_profiles if p["id"] != profile_id]
    save_storage(data)
    return {"status": "ok"}


@app.post("/api/lists")
async def api_add_to_list(payload: ListModifyRequest, _: Dict[str, Any] = Depends(verify_session)):
    if payload.list_type not in ("whitelist", "blacklist"):
        raise HTTPException(status_code=400, detail="Неверный тип списка.")
    uid = "".join(payload.user_id.split())
    if not uid.isdigit():
        raise HTTPException(status_code=400, detail="ID пользователя должен состоять только из цифр.")

    data = init_storage()
    if uid not in data[payload.list_type]:
        data[payload.list_type].append(uid)
        save_storage(data)
    return {"status": "ok"}


@app.delete("/api/lists/{list_type}/{user_id}")
async def api_remove_from_list(list_type: str, user_id: str, _: Dict[str, Any] = Depends(verify_session)):
    if list_type not in ("whitelist", "blacklist"):
        raise HTTPException(status_code=400, detail="Неверный тип списка.")
    data = init_storage()
    data[list_type] = [x for x in data[list_type] if x != user_id]
    save_storage(data)
    return {"status": "ok"}


@app.post("/api/parse")
async def api_run_parse(payload: ParseRequest, request: Request,
                        sess: Dict[str, Any] = Depends(verify_session)):
    data = init_storage()
    # лимиты и бан проверяем ДО поиска слота, чтобы не раскрывать лишнего
    if sess.get("role") != "admin":
        me = find_user(data, sess["username"])
        if me and me.get("banned"):
            raise HTTPException(status_code=403, detail="Аккаунт заблокирован.")
        lim = int(me.get("parse_limit", 0) or 0) if me else 0
        if lim > 0:
            today_start = int(time.time()) - 86400
            used = sum(1 for h in data.get("parse_history", [])
                       if h.get("user") == sess["username"] and int(h.get("ts", 0)) >= today_start)
            if used >= lim:
                raise HTTPException(status_code=429,
                                    detail=f"Дневной лимит парсингов исчерпан ({used}/{lim}).")

    account = next((a for a in data["accounts"] if a["id"] == payload.account_id), None)
    if not account:
        raise HTTPException(status_code=404, detail="Выбранный слот не найден.")

    my_profiles = get_user_profiles(data, sess["username"])
    profile = next((p for p in my_profiles if p["id"] == payload.profile_id), None)
    if not profile:
        raise HTTPException(status_code=404, detail="Профиль не найден в вашем списке.")

    async with PARSE_SEMAPHORE:
        try:
            result = await asyncio.wait_for(
                parse_stage_channel(
                    token=account["token"],
                    stage_channel_id=profile["channel_id"],
                    target_role_id=profile["role_id"],
                    whitelist=data["whitelist"],
                    blacklist=data["blacklist"],
                ),
                timeout=PARSE_TIMEOUT_SECONDS,
            )
        except asyncio.TimeoutError:
            raise HTTPException(status_code=504, detail="Discord не ответил вовремя — попробуйте ещё раз.")

        now_ts = int(time.time())
        data["parses_total"] = int(data.get("parses_total", 0)) + 1
        user = find_user(data, sess["username"])
        if user:
            user["parses_count"] = int(user.get("parses_count", 0)) + 1
            user["last_parse_at"] = now_ts

        member_ids = _member_ids(result.get("members"))
        snap = {
            "ts": now_ts,
            "total": int(result.get("total_in_stage", 0)),
            "role": int(result.get("count_role", 0)),
            "whitelist": int(result.get("count_whitelist", 0)),
            "hands": int(result.get("count_hand_raised", 0) or result.get("count_hands", 0) or 0),
            "members": member_ids,
            "name": profile.get("name", ""),
            "names": _collect_names(result, member_ids),
        }
        prev = _push_stage_snapshot(data, profile["id"], snap)
        metrics = _stage_metrics(profile["id"], prev, snap)
        _push_history(data, {
            "ts": now_ts,
            "user": sess["username"],
            "profile_id": profile["id"],
            "profile_name": profile.get("name", ""),
            "channel_id": profile.get("channel_id", ""),
            "account_id": account.get("id", ""),
            "total": snap["total"],
            "role": snap["role"],
            "whitelist": snap["whitelist"],
            "hands": snap["hands"],
            "joined": metrics["joined"],
            "left": metrics["left"],
            "joined_per_minute": metrics["joined_per_minute"],
            "peak": metrics["peak"],
        })
        result["metrics"] = metrics
        push_activity(data, "parse", f"{sess['username']} распарсил «{profile['name']}» "
                                     f"({result.get('total_in_stage', 0)} на трибуне)")
        # сессию фиксируем в хранилище при каждом парсинге — перезапуск сервера её не убьёт
        if sess.get("role") == "admin":
            data["admin_session"] = sess.get("token", "")
        else:
            user = find_user(data, sess["username"])
            if user:
                user["session_token"] = sess.get("token", "")
        await run_in_threadpool(save_storage, data)
        # продлеваем cookie, чтобы долгий парсинг не «съел» сессию
        response = JSONResponse({"status": "ok", "result": result})
        response.set_cookie(
            key=SESSION_COOKIE_NAME, value=sess.get("token", ""),
            httponly=True, samesite="lax", secure=is_https(request),
            max_age=SESSION_TTL_SECONDS, path="/",
        )
        return response


def _collect_names(result: Dict[str, Any], ids: List[str]) -> Dict[str, str]:
    """ID → имя из ответа парсера (по строке «ник — <@id>»)."""
    names: Dict[str, str] = {}
    text = str(result.get("formatted_text") or "")
    for line in text.splitlines():
        if "<@" not in line or "—" not in line:
            continue
        nick, _, mention = line.partition("—")
        uid = mention.replace("<@", "").replace(">", "").replace("!", "").strip()
        nick = nick.strip()
        if uid and nick and uid in set(ids):
            names[uid] = nick
    return names


def _member_ids(raw: Any) -> List[str]:
    """ID участников из ответа парсера: строки, числа или объекты — приводим к списку строк."""
    if not raw:
        return []
    if isinstance(raw, dict):
        raw = list(raw.keys())
    if isinstance(raw, (str, bytes)):
        raw = [raw]
    if not isinstance(raw, (list, tuple, set)):
        return []
    out: List[str] = []
    for item in raw:
        if isinstance(item, dict):
            user = item.get("user")
            value = item.get("id") or item.get("user_id")
            if not value and isinstance(user, dict):
                value = user.get("id")
        else:
            value = item
        value = str(value or "").strip()
        if value:
            out.append(value)
    return out


# ==============================================================================
# ИСТОРИЯ ПАРСИНГОВ И МЕТРИКИ ТРИБУНЫ
# ==============================================================================

HISTORY_LIMIT = 500          # сколько запусков хранить всего
SESSION_GAP_SECONDS = 900    # пустая трибуна дольше 15 минут закрывает сессию
STAGE_STATS_PUBLIC = False   # экран «Статистика трибуны» открыт только админу (пока в разработке)
STAGE_SNAPSHOT_LIMIT = 400   # сколько замеров хранить по одной трибуне


def _stage_metrics(profile_id: str, prev: Optional[Dict[str, Any]], cur: Dict[str, Any]) -> Dict[str, Any]:
    """Сравнивает прошлый и текущий замер трибуны и считает честную динамику."""
    now = int(cur["ts"])
    cur_ids = set(cur.get("members", []) or [])
    prev_ids = set(prev.get("members", []) or []) if prev else set()

    joined_ids = sorted(cur_ids - prev_ids) if prev else []
    left_ids = sorted(prev_ids - cur_ids) if prev else []

    # интервал в минутах; при частых замерах не даём ему схлопнуться в ноль
    minutes = ((now - int(prev["ts"])) / 60.0) if prev else 0.0
    per_min = None
    if minutes > 0.02:
        per_min = round(len(joined_ids) / minutes, 2)

    return {
        "joined": len(joined_ids),
        "left": len(left_ids),
        "joined_ids": joined_ids[:50],
        "left_ids": left_ids[:50],
        "minutes_since": round(minutes, 2),
        "joined_per_minute": per_min,
        "left_per_minute": round(len(left_ids) / minutes, 2) if minutes > 0.02 else None,
        "peak": max(int(cur.get("total", 0)), int(prev.get("peak", 0)) if prev else 0),
        "first": not bool(prev),
    }


def _fmt_duration(seconds: float) -> str:
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds} с"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} мин"
    hours, minutes = divmod(minutes, 60)
    if hours < 24:
        return f"{hours} ч {minutes} мин" if minutes else f"{hours} ч"
    days, hours = divmod(hours, 24)
    return f"{days} д {hours} ч" if hours else f"{days} д"


def _bucket_stage_sessions(data: Dict[str, Any], profile_ids: List[str]) -> List[Dict[str, Any]]:
    """Собирает сессии трибуны из снимков.

    Сессия = непрерывный промежуток, когда на трибуне были люди.
    Пауза длиннее SESSION_GAP_SECONDS (или пустая трибуна) закрывает сессию.
    Приход/уход считаются по разнице участников между соседними замерами
    одной и той же сессии.
    """
    sessions: List[Dict[str, Any]] = []
    stages = data.get("stage_history", {}) or {}

    for pid in profile_ids:
        snaps = sorted(stages.get(pid, []) or [], key=lambda x: int(x.get("ts", 0)))
        current: Optional[Dict[str, Any]] = None
        prev_ts = None
        prev_members: Optional[set] = None

        for snap in snaps:
            ts = int(snap.get("ts", 0))
            total = int(snap.get("total", 0) or 0)
            members = set(snap.get("members", []) or [])

            if current is not None and (total == 0 or ts - int(current["end"]) > SESSION_GAP_SECONDS):
                sessions.append(current)
                current = None

            if current is None:
                if total == 0:
                    prev_ts, prev_members = None, None
                    continue
                current = {
                    "profile_id": pid,
                    "name": snap.get("name", ""),
                    "start": ts, "end": ts,
                    "peak": total, "sum": total, "samples": 1,
                    "joined": 0, "left": 0,
                    "joined_ids": [], "left_ids": [],
                    "members": members,
                    "hands_peak": int(snap.get("hands", 0) or 0),
                }
                prev_ts, prev_members = ts, members
                continue

            # внутри сессии: разница с прошлым замером
            if prev_members is not None:
                joined = members - prev_members
                left = prev_members - members
                current["joined"] += len(joined)
                current["left"] += len(left)
                current["joined_ids"].extend(sorted(joined))
                current["left_ids"].extend(sorted(left))

            current["members"] = members
            current["end"] = ts
            current["peak"] = max(int(current["peak"]), total)
            current["sum"] += total
            current["samples"] += 1
            current["hands_peak"] = max(int(current["hands_peak"]), int(snap.get("hands", 0) or 0))
            prev_ts, prev_members = ts, members

        if current is not None:
            sessions.append(current)

    result: List[Dict[str, Any]] = []
    for item in sessions:
        duration = max(1, int(item["end"]) - int(item["start"]))
        avg = item["sum"] / item["samples"] if item["samples"] else 0
        minutes = duration / 60.0
        result.append({
            "profile_id": item["profile_id"],
            "name": item["name"],
            "start": int(item["start"]),
            "end": int(item["end"]),
            "duration": duration,
            "duration_human": _fmt_duration(duration),
            "peak": int(item["peak"]),
            "avg": round(avg, 1),
            "joined": int(item["joined"]),
            "left": int(item["left"]),
            "samples": int(item["samples"]),
            "joined_per_minute": round(item["joined"] / minutes, 2) if minutes >= 0.5 else None,
            "left_per_minute": round(item["left"] / minutes, 2) if minutes >= 0.5 else None,
            "turnover": round((item["joined"] + item["left"]) / max(1, item["peak"]), 2),
            "hands_peak": int(item["hands_peak"]),
        })
    return sorted(result, key=lambda x: x["start"])


def _median(values: List[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    mid = len(ordered) // 2
    if len(ordered) % 2:
        return float(ordered[mid])
    return (ordered[mid - 1] + ordered[mid]) / 2.0


def _push_history(data: Dict[str, Any], entry: Dict[str, Any]) -> None:
    hist = data.setdefault("parse_history", [])
    hist.append(entry)
    if len(hist) > HISTORY_LIMIT:
        del hist[: len(hist) - HISTORY_LIMIT]


# ==============================================================================
# ЖИВОЙ МОНИТОРИНГ ТРИБУНЫ (только админ)
# ==============================================================================

def _watch_names(data: Dict[str, Any], ids: List[str]) -> Dict[str, str]:
    """ID → человекочитаемое имя (из последнего снимка трибуны или профиля)."""
    ids_set = set(ids)
    names: Dict[str, str] = {}
    stages = data.get("stage_history", {}) or {}
    for snaps in stages.values():
        for snap in reversed(snaps or []):
            for uid, label in (snap.get("names") or {}).items():
                if uid in ids_set and uid not in names:
                    names[uid] = str(label)
    for uid in ids_set:
        names.setdefault(uid, f"User_{uid[-4:]}")
    return names


def _watch_public(w: Dict[str, Any]) -> Dict[str, Any]:
    now = time.time()
    events = list(w.get("events", []))[-40:]
    return {
        "id": w["id"],
        "running": bool(w.get("running")),
        "profile_id": w.get("profile_id"),
        "profile_name": w.get("profile_name", ""),
        "interval": w.get("interval", WATCH_INTERVAL_SECONDS),
        "started_at": int(w.get("started_at", now)),
        "elapsed": int(now - float(w.get("started_at", now))),
        "ticks": w.get("ticks", 0),
        "online": w.get("online", 0),
        "peak": w.get("peak", 0),
        "joined_total": w.get("joined_total", 0),
        "left_total": w.get("left_total", 0),
        "last_error": w.get("last_error"),
        "series": list(w.get("series", []))[-60:],
        "events": list(reversed(events)),
        "on_stage": list(w.get("on_stage", [])),
        "names": dict(w.get("names", {})),
        "report": w.get("report") or {},
    }


async def _watch_loop(watch_id: str) -> None:
    """Раз в N секунд снимает замер трибуны и копит отчёт."""
    w = WATCHES.get(watch_id)
    if not w:
        return
    while w.get("running"):
        started = time.time()
        try:
            data = init_storage()
            account = next((a for a in data.get("accounts", []) if a["id"] == w["account_id"]), None)
            profile = next((p for p in get_user_profiles(data, w["owner"]) if p["id"] == w["profile_id"]), None)
            if not account or not profile:
                w["last_error"] = "Слот или профиль удалён — мониторинг остановлен."
                w["running"] = False
                break
            result = await asyncio.wait_for(
                parse_stage_channel(
                    token=account["token"],
                    stage_channel_id=profile["channel_id"],
                    target_role_id=profile["role_id"],
                    whitelist=data.get("whitelist", []),
                    blacklist=data.get("blacklist", []),
                ),
                timeout=PARSE_TIMEOUT_SECONDS,
            )
            ids = _member_ids(result.get("members"))
            cur = set(ids)
            prev = set(w.get("last_ids", []))
            now_ts = int(time.time())

            joined = sorted(cur - prev) if w.get("ticks") else []
            left = sorted(prev - cur) if w.get("ticks") else []

            # имена: из разбора трибуны + из истории
            names = dict(w.get("names", {}))
            for uid in ids:
                if uid not in names:
                    names[uid] = f"User_{uid[-4:]}"
            w["names"] = names

            for uid in joined:
                w.setdefault("events", []).append(
                    {"ts": now_ts, "kind": "join", "uid": uid, "name": names.get(uid, uid)})
            for uid in left:
                w.setdefault("events", []).append(
                    {"ts": now_ts, "kind": "leave", "uid": uid, "name": names.get(uid, uid)})
            if len(w.get("events", [])) > 400:
                del w["events"][: len(w["events"]) - 400]

            w["ticks"] = int(w.get("ticks", 0)) + 1
            w["joined_total"] = int(w.get("joined_total", 0)) + len(joined)
            w["left_total"] = int(w.get("left_total", 0)) + len(left)
            w["online"] = len(cur)
            w["peak"] = max(int(w.get("peak", 0)), len(cur))
            w["last_ids"] = ids
            w["on_stage"] = ids
            w["last_error"] = None
            w["fail_streak"] = 0
            w["last_tick"] = now_ts
            w.setdefault("series", []).append({"ts": now_ts, "n": len(cur)})
            if len(w.get("series", [])) > 120:
                del w["series"][: len(w["series"]) - 120]
            w["report"] = {
                "joined": len(joined),
                "left": len(left),
                "joined_names": [names.get(u, u) for u in joined[:20]],
                "left_names": [names.get(u, u) for u in left[:20]],
                "minutes_since": round((now_ts - int(w.get("last_tick") or now_ts)) / 60.0, 2),
            }
            if joined or left:
                msg = []
                if joined:
                    msg.append(f"+{len(joined)} пришло")
                if left:
                    msg.append(f"−{len(left)} ушло")
                push_activity(data, "watch", f"{w.get('profile_name', 'трибуна')}: {', '.join(msg)}")
                save_storage(data)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            w["last_error"] = str(e)[:200]
            w["ticks"] = int(w.get("ticks", 0)) + 1
            w["fail_streak"] = int(w.get("fail_streak", 0)) + 1
            if w["fail_streak"] >= 4:
                w["running"] = False
                break

        # пауза до следующего замера, но не дольше лимита
        elapsed = time.time() - started
        wait = max(1.0, float(w.get("interval", WATCH_INTERVAL_SECONDS)) - elapsed)
        await asyncio.sleep(wait)
        if time.time() - float(w.get("started_at", time.time())) > WATCH_MAX_SECONDS:
            w["running"] = False
            break

    w["running"] = False


@app.post("/api/watch/start")
async def api_watch_start(payload: WatchStartRequest,
                          sess: Dict[str, Any] = Depends(require_admin)):
    data = init_storage()
    account = next((a for a in data.get("accounts", []) if a["id"] == payload.account_id), None)
    if not account:
        raise HTTPException(status_code=404, detail="Выбранный слот не найден.")
    profile = next((p for p in get_user_profiles(data, sess["username"]) if p["id"] == payload.profile_id), None)
    if not profile:
        raise HTTPException(status_code=404, detail="Профиль не найден.")

    interval = max(4, min(120, int(payload.interval or WATCH_INTERVAL_SECONDS)))
    # старые мониторинги этого профиля останавливаем
    for wid, old in list(WATCHES.items()):
        if old.get("profile_id") == payload.profile_id and old.get("running"):
            old["running"] = False
    # чистим завершённые, чтобы словарь не рос
    for wid, old in list(WATCHES.items()):
        if not old.get("running") and time.time() - float(old.get("started_at", 0)) > 3600:
            WATCHES.pop(wid, None)

    watch_id = secrets.token_urlsafe(8)
    WATCHES[watch_id] = {
        "id": watch_id,
        "owner": sess["username"],
        "account_id": payload.account_id,
        "profile_id": payload.profile_id,
        "profile_name": profile.get("name", "трибуна"),
        "interval": interval,
        "started_at": time.time(),
        "running": True,
        "ticks": 0,
        "online": 0,
        "peak": 0,
        "joined_total": 0,
        "left_total": 0,
        "series": [],
        "events": [],
        "last_ids": [],
        "names": {},
        "last_error": None,
    }
    asyncio.create_task(_watch_loop(watch_id))
    return {"status": "ok", "watch": _watch_public(WATCHES[watch_id])}


@app.get("/api/watch/{watch_id}")
async def api_watch_get(watch_id: str, sess: Dict[str, Any] = Depends(require_admin)):
    w = WATCHES.get(watch_id)
    if not w:
        raise HTTPException(status_code=404, detail="Мониторинг не найден или уже остановлен.")
    return {"status": "ok", "watch": _watch_public(w)}


@app.post("/api/watch/{watch_id}/stop")
async def api_watch_stop(watch_id: str, sess: Dict[str, Any] = Depends(require_admin)):
    w = WATCHES.get(watch_id)
    if not w:
        raise HTTPException(status_code=404, detail="Мониторинг уже остановлен.")
    w["running"] = False
    return {"status": "ok", "watch": _watch_public(w)}


def _push_stage_snapshot(data: Dict[str, Any], profile_id: str, snap: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    stages = data.setdefault("stage_history", {})
    arr = stages.setdefault(profile_id, [])
    prev = arr[-1] if arr else None
    arr.append(snap)
    if len(arr) > STAGE_SNAPSHOT_LIMIT:
        del arr[: len(arr) - STAGE_SNAPSHOT_LIMIT]
    return prev


@app.get("/api/history")
async def api_history(limit: int = 60, sess: Dict[str, Any] = Depends(verify_session)):
    data = init_storage()
    hist = list(data.get("parse_history", []))
    if sess.get("role") != "admin":
        hist = [h for h in hist if h.get("user") == sess["username"]]
    hist = list(reversed(hist))[:max(1, min(limit, 300))]
    return {"history": hist, "total": len(hist)}


@app.get("/api/history.csv")
async def api_history_csv(sess: Dict[str, Any] = Depends(verify_session)):
    import csv, io
    data = init_storage()
    hist = list(data.get("parse_history", []))
    if sess.get("role") != "admin":
        hist = [h for h in hist if h.get("user") == sess["username"]]
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=";")
    w.writerow(["время", "пользователь", "профиль", "на трибуне", "с ролью", "white list",
                "подняли руку", "пришло", "ушло", "чел/мин", "пик"])
    for h in reversed(hist):
        w.writerow([
            time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(h.get("ts", 0)))),
            h.get("user", ""), h.get("profile_name", ""), h.get("total", 0), h.get("role", 0),
            h.get("whitelist", 0), h.get("hands", 0), h.get("joined", 0), h.get("left", 0),
            h.get("joined_per_minute") if h.get("joined_per_minute") is not None else "",
            h.get("peak", 0),
        ])
    csv_bytes = ("\ufeff" + buf.getvalue()).encode("utf-8")
    filename = f"parser-history-{time.strftime('%Y%m%d-%H%M')}.csv"
    return Response(content=csv_bytes, media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@app.get("/api/stage/stats")
async def api_stage_stats(profile_id: str = "", hours: int = 24,
                          sess: Dict[str, Any] = Depends(verify_session)):
    """Аналитика трибуны: сессии, люди, темп прихода/ухода, пики, по часам."""
    if not STAGE_STATS_PUBLIC and sess.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Статистика трибуны пока в разработке")

    data = init_storage()

    # какие профили можно смотреть
    my_profiles = get_user_profiles(data, sess["username"])
    if sess.get("role") == "admin":
        for arr in data.get("user_profiles", {}).values():
            if isinstance(arr, list):
                my_profiles = my_profiles + arr
    profiles_map = {p["id"]: p for p in my_profiles if p.get("id")}

    hours = max(1, min(int(hours or 24), 24 * 90))
    now = int(time.time())
    since = now - hours * 3600

    stages = data.get("stage_history", {}) or {}
    allowed = list(profiles_map.keys())
    if profile_id:
        allowed = [profile_id] if profile_id in stages else []
    else:
        allowed = [pid for pid in allowed if pid in stages] or list(stages.keys())

    sessions = [x for x in _bucket_stage_sessions(data, allowed) if x["end"] >= since]

    # история запусков за период
    hist = [h for h in data.get("parse_history", []) if int(h.get("ts", 0)) >= since]
    if sess.get("role") != "admin":
        hist = [h for h in hist if h.get("user") == sess["username"]]
    if profile_id:
        hist = [h for h in hist if h.get("profile_id") == profile_id]

    totals = [int(h.get("total", 0)) for h in hist]
    runs = len(hist)

    joined = sum(x["joined"] for x in sessions)
    left = sum(x["left"] for x in sessions)
    peak = max((x["peak"] for x in sessions), default=0)
    live = [x for x in sessions if x["end"] >= now - 1800]
    current = max((x["peak"] for x in live), default=0)

    # реальные темпы: по сессиям, взвешенно по длительности
    rate_values = [x["joined_per_minute"] for x in sessions if x["joined_per_minute"] is not None]
    total_minutes = sum(x["duration"] for x in sessions) / 60.0
    avg_rate = round(joined / total_minutes, 2) if total_minutes > 0.5 else 0.0

    durations = [x["duration"] for x in sessions]
    avg_duration = round(sum(durations) / len(durations)) if durations else 0

    # почасовые бакеты: приход/уход по замеру, заполненность по последнему замеру часа
    buckets: Dict[int, Dict[str, Any]] = {}
    allowed_set = set(allowed)
    snapshots = []
    for pid in allowed_set:
        for snap in (data.get("stage_history", {}) or {}).get(pid, []) or []:
            ts = int(snap.get("ts", 0))
            if ts >= since:
                snapshots.append(snap)
    snapshots.sort(key=lambda x: int(x.get("ts", 0)))

    for h in hist:
        ts = int(h.get("ts", 0))
        key = ts - (ts % 3600)
        b = buckets.setdefault(key, {"ts": key, "joined": 0, "left": 0, "peak": 0, "last": 0})
        b["joined"] += int(h.get("joined", 0) or 0)
        b["left"] += int(h.get("left", 0) or 0)
        b["peak"] = max(b["peak"], int(h.get("total", 0) or 0))
    for snap in snapshots:
        key = int(snap.get("ts", 0)) - (int(snap.get("ts", 0)) % 3600)
        b = buckets.setdefault(key, {"ts": key, "joined": 0, "left": 0, "peak": 0, "last": 0})
        b["last"] = int(snap.get("total", 0) or 0)
        b["peak"] = max(b["peak"], int(snap.get("total", 0) or 0))

    series = []
    for key in sorted(buckets):
        b = buckets[key]
        series.append({
            "ts": key,
            "label": time.strftime("%H:00", time.localtime(key)),
            "joined": b["joined"],
            "left": b["left"],
            "avg_total": b["last"] or b["peak"],
            "peak": b["peak"],
        })

    # сводка по профилям — из сессий
    per_profile: Dict[str, Dict[str, Any]] = {}
    for x in sessions:
        p = per_profile.setdefault(x["profile_id"], {
            "profile_id": x["profile_id"],
            "name": x["name"] or profiles_map.get(x["profile_id"], {}).get("name", "—"),
            "sessions": 0, "joined": 0, "left": 0, "peak": 0,
            "minutes": 0, "avg_sum": 0.0, "last_ts": 0,
        })
        p["sessions"] += 1
        p["joined"] += x["joined"]
        p["left"] += x["left"]
        p["peak"] = max(p["peak"], x["peak"])
        p["minutes"] += x["duration"] / 60.0
        p["avg_sum"] += x["avg"]
        p["last_ts"] = max(p["last_ts"], x["end"])
    for p in per_profile.values():
        p["avg_total"] = round(p["avg_sum"] / p["sessions"], 1) if p["sessions"] else 0
        p["duration_human"] = _fmt_duration(p["minutes"] * 60)
        p.pop("avg_sum", None)
        p.pop("minutes", None)

    hottest = max(series, key=lambda x: x["joined"]) if series else None

    return {
        "profile_id": profile_id,
        "hours": hours,
        "runs": runs,
        "sessions": len(sessions),
        "avg_total": round(sum(totals) / runs, 1) if runs else 0,
        "max_total": peak,
        "min_total": min(totals) if totals else 0,
        "current": current,
        "joined": joined,
        "left": left,
        "net": joined - left,
        "avg_joined": round(joined / len(sessions), 2) if sessions else 0,
        "avg_left": round(left / len(sessions), 2) if sessions else 0,
        "avg_rate": avg_rate,
        "max_rate": max(rate_values) if rate_values else 0,
        "median_rate": round(_median(rate_values), 2) if rate_values else 0,
        "avg_session_duration": avg_duration,
        "avg_session_duration_human": _fmt_duration(avg_duration),
        "hottest_hour": hottest,
        "series": series,
        "recent_sessions": sorted(sessions, key=lambda x: -x["start"])[:12],
        "last": (hist[-1] if hist else None),
        "peak_session": (max(sessions, key=lambda x: x["peak"]) if sessions else None),
        "longest_session": (max(sessions, key=lambda x: x["duration"]) if sessions else None),
        "profiles": sorted(per_profile.values(), key=lambda x: -x["sessions"]),
        "available_profiles": [{"id": p["id"], "name": p.get("name", "—")} for p in profiles_map.values()],
    }


@app.get("/api/admin/overview")
async def api_admin_overview(_: Dict[str, Any] = Depends(require_admin)):
    """Расширенная админ-сводка: пользователи, баны, активность по дням."""
    data = init_storage()
    now = time.time()
    users = data.get("users", [])
    hist = data.get("parse_history", [])

    day_buckets: Dict[str, Dict[str, int]] = {}
    for i in range(6, -1, -1):
        key = time.strftime("%Y-%m-%d", time.localtime(now - i * 86400))
        day_buckets[key] = {"date": key, "label": time.strftime("%d.%m", time.localtime(now - i * 86400)),
                            "parses": 0, "users": 0}
    for h in hist:
        key = time.strftime("%Y-%m-%d", time.localtime(int(h.get("ts", 0))))
        if key in day_buckets:
            day_buckets[key]["parses"] += 1
    for u in users:
        key = time.strftime("%Y-%m-%d", time.localtime(int(u.get("created_at", 0))))
        if key in day_buckets:
            day_buckets[key]["users"] += 1

    top = {}
    for h in hist:
        uname = h.get("user", "—")
        top[uname] = top.get(uname, 0) + 1

    return {
        "users_total": len(users),
        "users_banned": sum(1 for u in users if u.get("banned")),
        "users_with_limit": sum(1 for u in users if int(u.get("parse_limit", 0) or 0) > 0),
        "sessions_total": sum(1 for s in ACTIVE_SESSIONS.values() if s.get("exp", 0) > now),
        "parses_24h": sum(1 for h in hist if int(h.get("ts", 0)) >= now - 86400),
        "parses_7d": sum(1 for h in hist if int(h.get("ts", 0)) >= now - 7 * 86400),
        "days": list(day_buckets.values()),
        "top_users": sorted(({"user": k, "parses": v} for k, v in top.items()), key=lambda x: -x["parses"])[:5],
        "banned": [{"username": u.get("username"), "account_id": u.get("account_id"),
                    "ban_reason": u.get("ban_reason", ""), "banned_at": u.get("banned_at", 0)}
                   for u in users if u.get("banned")],
    }


HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="ru" data-theme="indigo">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="dark light">
<meta name="robots" content="noindex, nofollow">
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; script-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; connect-src 'self'; base-uri 'self'; form-action 'self'">
<title>Parser — панель управления</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;700&display=swap" rel="stylesheet">
<link rel="stylesheet" href="/static/style.css?v=3">
<script src="/static/icons.js?v=3"></script>
<script src="/static/theme.js?v=3"></script>
<script>window.PIcon = (window.PIcon || function (n, c) { return '<span class="' + (c || 'ico') + '" data-ico="' + n + '"></span>'; });</script>
</head>
<body>

<!-- ---------- фон ---------- -->
<div class="bg-obsidian" aria-hidden="true"></div>
<div class="bg-grid" aria-hidden="true"></div>
<div class="dark-orb orb-a" aria-hidden="true"></div>
<div class="dark-orb orb-b" aria-hidden="true"></div>
<div class="bg-noise" aria-hidden="true"></div>

<!-- ================= ЭКРАН ВХОДА ================= -->
<div id="authView" class="auth-wrapper" style="display:none">
  <div class="auth-shell">

    <aside class="auth-aside">
      <div class="brand">
        <div class="logo-box"><i data-ico="radar"></i></div>
        <div>
          <div class="brand-name">Parser</div>
          <div class="brand-sub">stage channel toolkit</div>
        </div>
      </div>
      <h2>Участники трибун Discord<br>в одном окне</h2>
      <p>Парсинг голосовых трибун, роли, White&nbsp;/&nbsp;Black&nbsp;List и личные профили — без лишних движений.</p>
      <ul class="auth-feats">
        <li><i data-ico="shield"></i><span>Пароли хранятся только в виде PBKDF2-хэша</span></li>
        <li><i data-ico="id"></i><span>Свой ID для каждого аккаунта</span></li>
        <li><i data-ico="bolt2"></i><span>Парсинг трибуны за один клик</span></li>
      </ul>
      <div class="foot">© Parser · доступ только по логину</div>
    </aside>

    <div class="auth-main">
      <div class="auth-switch" role="tablist">
        <button type="button" id="modeLoginBtn" class="auth-mode-btn active" onclick="setAuthMode('login')">
          <i data-ico="login"></i> Вход
        </button>
        <button type="button" id="modeRegisterBtn" class="auth-mode-btn" onclick="setAuthMode('register')">
          <i data-ico="userPlus"></i> Регистрация
        </button>
      </div>

      <div id="authError" class="auth-error"></div>

      <form id="loginForm" autocomplete="on">
        <h1>С возвращением</h1>
        <p class="sub">Введите логин и пароль, чтобы продолжить.</p>
        <div class="input-group">
          <label for="loginUsername">Логин</label>
          <input type="text" id="loginUsername" class="input-field" placeholder="Ваш логин" autocomplete="username" required>
        </div>
        <div class="input-group">
          <label for="loginPassword">Пароль</label>
          <div class="pw-wrap">
            <input type="password" id="loginPassword" class="input-field" placeholder="••••••••" autocomplete="current-password" required>
            <button type="button" class="pw-toggle" data-pw="loginPassword" aria-label="Показать пароль"><i data-ico="eye"></i></button>
          </div>
        </div>
        <button type="submit" id="loginBtn" class="btn btn-primary btn-lg btn-block">
          <i data-ico="login"></i> Войти
        </button>
      </form>

      <form id="registerForm" style="display:none" autocomplete="on">
        <h1>Создать аккаунт</h1>
        <p class="sub">Логин 3–32 символа, пароль от 8 символов.</p>
        <div class="input-group">
          <label for="regUsername">Логин</label>
          <input type="text" id="regUsername" class="input-field" placeholder="Латинские буквы, цифры, _ . -" autocomplete="username" required>
        </div>
        <div class="input-group">
          <label for="regPassword">Пароль</label>
          <div class="pw-wrap">
            <input type="password" id="regPassword" class="input-field" placeholder="Минимум 8 символов" autocomplete="new-password" required>
            <button type="button" class="pw-toggle" data-pw="regPassword" aria-label="Показать пароль"><i data-ico="eye"></i></button>
          </div>
          <div class="pw-meter" id="pwMeter" data-score="0"><span></span><span></span><span></span><span></span></div>
          <div class="pw-text" id="pwText">Надёжность пароля</div>
        </div>
        <div class="input-group">
          <label for="regPassword2">Повторите пароль</label>
          <input type="password" id="regPassword2" class="input-field" placeholder="Ещё раз" autocomplete="new-password" required>
        </div>
        <p class="field-hint">Ваш личный ID будет выдан автоматически после регистрации.</p>
        <button type="submit" id="regBtn" class="btn btn-emerald btn-lg btn-block">
          <i data-ico="userPlus"></i> Зарегистрироваться
        </button>
      </form>
    </div>

  </div>
</div>

<!-- ================= ПАНЕЛЬ ================= -->
<div id="dashboardView" class="dashboard">

  <header class="topbar black-card">
    <div class="topbar-left">
      <div class="brand">
        <div class="logo-box"><i data-ico="radar"></i></div>
        <div>
          <div class="brand-name">Parser</div>
          <div class="brand-sub">stage channel toolkit</div>
        </div>
      </div>
    </div>
    <div class="topbar-right">
      <button onclick="openProfile()" class="user-chip" title="Открыть мой профиль">
        <span class="avatar" id="myAvatar">?</span>
        <span id="myName">—</span>
        <span class="uid" id="myUid"></span>
        <span class="badge" id="userBadge">user</span>
      </button>
      <button onclick="loadState()" class="btn btn-outline btn-icon" title="Обновить"><i data-ico="refresh"></i></button>
      <button onclick="logout()" class="btn btn-outline btn-icon" title="Выйти"><i data-ico="logout"></i></button>
    </div>
  </header>

  <nav class="nav-tabs" id="mainNav" aria-label="Разделы панели">
    <button class="tab-btn active" data-tab="tab-parser" onclick="switchTab('tab-parser', this)" title="Парсинг трибуны">
      <i data-ico="play"></i> <span class="tab-txt">Парсинг</span>
    </button>
    <button class="tab-btn" data-tab="tab-profiles" onclick="switchTab('tab-profiles', this)" title="Профили трибун">
      <i data-ico="layers3"></i> <span class="tab-txt">Профили</span> <span class="count" id="countProfiles">0</span>
    </button>
    <button class="tab-btn" data-tab="tab-lists" onclick="switchTab('tab-lists', this)" title="White / Black List">
      <i data-ico="scale"></i> <span class="tab-txt">White / Black</span>
    </button>
    <button class="tab-btn" data-tab="tab-me" onclick="switchTab('tab-me', this)" title="Мой профиль">
      <i data-ico="userShield"></i> <span class="tab-txt">Мой профиль</span>
    </button>
    <button class="tab-btn is-sep" data-tab="tab-stage" id="stageTabBtn" onclick="switchTab('tab-stage', this)" title="Статистика трибуны">
      <i data-ico="broadcast"></i> <span class="tab-txt">Трибуна</span> <span class="count count-soon">beta</span>
    </button>
    <button class="tab-btn" data-tab="tab-history" onclick="switchTab('tab-history', this)" title="История парсингов">
      <i data-ico="historyClock"></i> <span class="tab-txt">История</span>
    </button>
    <button id="adminUsersTab" class="tab-btn is-sep" data-tab="tab-users" style="display:none" onclick="switchTab('tab-users', this)" title="Пользователи">
      <i data-ico="userGroup"></i> <span class="tab-txt">Люди</span> <span class="count" id="countUsers">0</span>
    </button>
    <button id="adminTokensTab" class="tab-btn" data-tab="tab-tokens" style="display:none" onclick="switchTab('tab-tokens', this)" title="Токены (слоты)">
      <i data-ico="keyRound"></i> <span class="tab-txt">Токены</span> <span class="count" id="countTokens">0</span>
    </button>
    <button id="adminStatsTab" class="tab-btn" data-tab="tab-stats" style="display:none" onclick="switchTab('tab-stats', this)" title="Статистика панели">
      <i data-ico="gauge3"></i> <span class="tab-txt">Сводка</span>
    </button>
  </nav>

  <main class="wrap">

    <!-- ---------- Парсинг ---------- -->
    <section id="tab-parser" class="tab-section active">
      <div class="hero-banner">
        <div class="hb-glow"></div>
        <div class="hb-left">
          <span class="eyebrow"><span class="live-dot"></span> трибуна под контролем</span>
          <h1>Парсинг трибуны</h1>
          <p>Участники, роли, White List и поднятые руки — одним запуском, без ручной сверки.</p>
          <div class="hb-badges">
            <span class="hb-badge"><i data-ico="speed"></i> за пару секунд</span>
            <span class="hb-badge"><i data-ico="shield"></i> без бана</span>
            <span class="hb-badge"><i data-ico="historyClock"></i> история запусков</span>
          </div>
        </div>
        <div class="hb-right">
          <div class="hb-ring" id="hbRing"><b id="hbCount">0</b><span>на трибуне</span></div>
        </div>
      </div>
      <div class="grid-parser">
        <div class="black-card pad">
          <div class="head-row"><div class="card-label">Параметры запуска</div></div>

          <div class="input-group">
            <label for="selectSlot">Слот подключения</label>
            <select id="selectSlot" class="select-field"></select>
          </div>
          <div class="input-group">
            <label for="selectProfile">Профиль трибуны</label>
            <select id="selectProfile" class="select-field"></select>
          </div>

          <div id="profilePreview" class="kv" style="display:none">
            <div class="kv-row"><span class="k">Stage ID</span><span class="v" id="prevStage"></span></div>
            <div class="kv-row"><span class="k">Role ID</span><span class="v" id="prevRole"></span></div>
          </div>

          <button id="runParseBtn" onclick="runParser()" class="btn btn-primary btn-lg btn-block">
            <i data-ico="radarSweep"></i> Запустить парсинг
          </button>

          <div class="parse-status" id="parseStatus">
            <span class="ps-dot"></span>
            <div><b id="psTitle">Готово к запуску</b><span id="psSub">Слот и профиль выбраны — можно стартовать</span></div>
          </div>
        </div>

        <div class="black-card pad">
          <div class="head-row">
            <div class="card-label">Результат</div>
            <div class="row-actions">
              <button onclick="toggleRaw()" class="btn btn-outline" id="rawBtn"><i data-ico="terminalCmd"></i> Сырой текст</button>
              <button onclick="copyOut()" class="btn btn-outline"><i data-ico="copy"></i> Копировать</button>
              <button onclick="saveTxt()" class="btn btn-outline"><i data-ico="download"></i> .txt</button>
            </div>
          </div>

          <div id="metaLine" class="muted" style="display:none;margin-bottom:12px"></div>

          <div class="stats-4">
            <div class="stat-item"><div class="stat-n" id="stTotal">0</div><div class="stat-t">На трибуне</div></div>
            <div class="stat-item"><div class="stat-n" id="stRole">0</div><div class="stat-t">С ролью</div></div>
            <div class="stat-item"><div class="stat-n" id="stWL">0</div><div class="stat-t">White List</div></div>
            <div class="stat-item"><div class="stat-n" id="stHand">0</div><div class="stat-t">Подняли руку</div></div>
          </div>

          <div class="out-wrap">
            <div class="member-board" id="memberBoard"></div>
            <textarea id="parseOut" class="out-area raw-out" readonly placeholder=""></textarea>
            <div class="out-empty" id="outEmpty">
              <div class="oe-ico"><i data-ico="radar"></i></div>
              <b>Здесь будет результат</b>
              <span>Нажмите «Запустить парсинг» — список участников, роли и метрики появятся сразу.</span>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- ---------- Профили ---------- -->
    <section id="tab-profiles" class="tab-section">
      <div class="page-head">
        <div><h1><i data-ico="layers3"></i> Профили трибун</h1>
          <p>Каждая трибуна — ID канала и ID роли. Сохраните один раз и парсите в клик</p></div>
        <div class="head-stats">
          <div class="hs"><b id="profCount">0</b><span>профилей</span></div>
          <div class="hs"><b id="profReady">0</b><span>готовы</span></div>
        </div>
      </div>
      <div class="grid-2">
        <div class="black-card pad card-sticky">
          <div class="card-label"><i data-ico="plusCircle2"></i>Новая трибуна</div>
          <form id="profileForm">
            <div class="input-group">
              <label for="profName">Название</label>
              <input type="text" id="profName" class="input-field" placeholder="Например: Main stage" required>
            </div>
            <div class="input-group">
              <label for="profChannel">ID трибуны (Stage Channel ID)</label>
              <input type="text" id="profChannel" class="input-field mono" inputmode="numeric" placeholder="000000000000000000" required>
            </div>
            <div class="input-group">
              <label for="profRole">ID роли (Role ID)</label>
              <input type="text" id="profRole" class="input-field mono" inputmode="numeric" placeholder="000000000000000000" required>
            </div>
            <button type="submit" class="btn btn-primary btn-block"><i data-ico="plus"></i> Сохранить профиль</button>
          </form>
        </div>
        <div class="black-card pad">
          <div class="card-label"><i data-ico="layers3"></i>Сохранённые трибуны
            <span class="cl-badge" id="profCountBadge">0</span></div>
          <div class="list-toolbar">
            <div class="search-box">
              <i data-ico="search"></i>
              <input type="text" id="profSearch" placeholder="Поиск по названию или ID" oninput="filterProfiles()">
            </div>
            <div class="view-switch">
              <button class="vs-btn is-on" data-view="grid" onclick="setProfView('grid')" title="Плитка"><i data-ico="grid3"></i></button>
              <button class="vs-btn" data-view="list" onclick="setProfView('list')" title="Список"><i data-ico="listBullet"></i></button>
            </div>
          </div>
          <div id="profilesList" class="pcard-grid"></div>
        </div>
      </div>
    </section>

    <!-- ---------- Списки ---------- -->
    <section id="tab-lists" class="tab-section">
      <div class="page-head">
        <div><h1><i data-ico="scale"></i> White / Black List</h1>
          <p>Белый список — свои, чёрный — те, кого помечаем отдельно</p></div>
        <div class="head-stats">
          <div class="hs ok"><b id="wlCount">0</b><span>в белом</span></div>
          <div class="hs bad"><b id="blCount">0</b><span>в чёрном</span></div>
        </div>
      </div>
      <div class="grid-2">
        <div class="black-card pad list-card wl-card">
          <div class="lc-head">
            <span class="lc-ico"><i data-ico="shieldCheck"></i></span>
            <div><b>White List</b><span>свои люди на трибуне</span></div>
          </div>
          <div class="lc-add">
            <input type="text" id="wlInput" class="input-field mono" inputmode="numeric" placeholder="ID пользователя">
            <button onclick="addListId('whitelist')" class="btn btn-emerald"><i data-ico="plus"></i> Добавить</button>
          </div>
          <div id="wlChips" class="chips"></div>
          <div class="lc-stats"><b id="wlStat">0</b> ID сохранено</div>
        </div>
        <div class="black-card pad list-card bl-card">
          <div class="lc-head">
            <span class="lc-ico"><i data-ico="shieldX"></i></span>
            <div><b>Black List</b><span>помечаем отдельно</span></div>
          </div>
          <div class="lc-add">
            <input type="text" id="blInput" class="input-field mono" inputmode="numeric" placeholder="ID пользователя">
            <button onclick="addListId('blacklist')" class="btn btn-danger"><i data-ico="plus"></i> Добавить</button>
          </div>
          <div id="blChips" class="chips"></div>
          <div class="lc-stats"><b id="blStat">0</b> ID сохранено</div>
        </div>
      </div>
    </section>

    <!-- ---------- Мой профиль ---------- -->
    <section id="tab-me" class="tab-section">
      <div class="page-head">
        <div><h1><i data-ico="userShield"></i> Мой профиль</h1>
          <p>Данные аккаунта, пароль и активные сессии</p></div>
      </div>
      <div class="me-hero">
        <div class="me-glow"></div>
        <span class="avatar xl me-av" id="meAvatar">?</span>
        <div class="me-meta">
          <div class="me-name" id="meName">—</div>
          <div class="me-id" id="meId">ID: —</div>
          <div class="me-tags"><span class="badge" id="meRole">user</span></div>
        </div>
        <div class="me-rings">
          <div class="mr"><b id="meSessCount">0</b><span>сессий</span></div>
          <div class="mr"><b id="meDays">0</b><span>дней в системе</span></div>
        </div>
      </div>
      <div class="grid-2">
        <div class="black-card pad">
          <div class="card-label">Аккаунт</div>
          <div class="kv">
            <div class="kv-row"><span class="k">Зарегистрирован</span><span class="v" id="meCreated">—</span></div>
            <div class="kv-row"><span class="k">Последний вход</span><span class="v" id="meLastLogin">—</span></div>
            <div class="kv-row"><span class="k">Ваш IP</span><span class="v" id="meIp">—</span></div>
            <div class="kv-row"><span class="k">Профилей трибун</span><span class="v" id="meProfiles">0</span></div>
            <div class="kv-row"><span class="k">Парсингов выполнено</span><span class="v" id="meParses">0</span></div>
          </div>
          <p class="muted">ID выдаётся автоматически при регистрации. Свой ID может задать только администратор.</p>
        </div>

        <div class="black-card pad">
          <div class="card-label">Смена пароля</div>
          <form id="pwForm">
            <div class="input-group">
              <label for="oldPw">Текущий пароль</label>
              <input type="password" id="oldPw" class="input-field" autocomplete="current-password" required>
            </div>
            <div class="input-group">
              <label for="newPw">Новый пароль</label>
              <input type="password" id="newPw" class="input-field" autocomplete="new-password" placeholder="Минимум 8 символов" required>
              <div class="pw-meter" id="pwMeter2" data-score="0"><span></span><span></span><span></span><span></span></div>
              <div class="pw-text" id="pwText2">Надёжность пароля</div>
            </div>
            <button type="submit" class="btn btn-primary btn-block"><i data-ico="keyRound"></i> Сменить пароль</button>
          </form>
          <div class="head-row" style="margin-top:22px"><div class="card-label">Мои сессии</div></div>
          <div id="mySessions" class="list-box"></div>
        </div>
      </div>
    </section>

    <!-- ---------- Статистика трибуны ---------- -->
    <section id="tab-stage" class="tab-section">
      <div id="stageLocked" class="locked-screen" style="display:none">
        <div class="locked-card">
          <div class="locked-glow"></div>
          <div class="locked-ico"><i data-ico="telescope2"></i></div>
          <span class="locked-badge">в разработке</span>
          <h2>Статистика трибуны скоро появится</h2>
          <p>Мы собираем метрики по-новому: сессии захода людей, приход и уход по замерам,
             темп в минуту, пики и рекорды. Экран откроется, как только данные наберутся.</p>
          <ul class="locked-feats">
            <li><i data-ico="hourglass2"></i><span>Сессии: сколько длился заход и сколько людей прошло</span></li>
            <li><i data-ico="speed"></i><span>Темп прихода в минуту и оборот зрителей</span></li>
            <li><i data-ico="trophy"></i><span>Пики, средний онлайн и рекорды периода</span></li>
          </ul>
          <div class="locked-foot">
            <button class="btn btn-primary" onclick="switchTab('tab-parser', document.querySelector('[data-tab=\'tab-parser\']'))">
              <i data-ico="radarSweep"></i> К парсингу
            </button>
            <span class="muted">Пока доступна история парсингов</span>
          </div>
        </div>
      </div>
      <div id="stageLive">
      <div class="watch-card" id="watchCard">
        <div class="watch-glow"></div>
        <div class="watch-head">
          <div class="watch-title">
            <span class="watch-ico"><i data-ico="sensor"></i></span>
            <div>
              <h3>Живой мониторинг трибуны</h3>
              <p class="muted">Замер каждые несколько секунд: кто зашёл, кто вышел, как меняется онлайн</p>
            </div>
          </div>
          <div class="watch-actions">
            <select id="watchProfileSel" class="select-field"></select>
            <select id="watchIntervalSel" class="select-field select-sm">
              <option value="5">каждые 5 с</option>
              <option value="8" selected>каждые 8 с</option>
              <option value="15">каждые 15 с</option>
              <option value="30">каждые 30 с</option>
            </select>
            <button class="btn btn-primary" id="watchToggle" onclick="toggleWatch()">
              <i data-ico="play"></i> <span id="watchToggleTxt">Следить</span>
            </button>
          </div>
        </div>
        <div class="watch-body" id="watchBody">
          <div class="watch-empty">
            <i data-ico="sensor"></i>
            <span>Нажмите «Следить» — и здесь появится поток: кто поднялся, кто ушёл, сколько людей на трибуне прямо сейчас</span>
          </div>
        </div>
      </div>
      <div class="stage-hero">
        <div class="hero-glow"></div>
        <div class="hero-main">
          <div class="hero-top">
            <span class="eyebrow"><span class="live-dot"></span> live-аналитика трибуны</span>
            <div class="hero-controls">
              <select id="stageProfileSel" class="select-field" onchange="loadStageStats()"></select>
              <div class="segmented" id="stageRangeSeg">
                <button class="active" onclick="setStageRange(24, this)">24 ч</button>
                <button onclick="setStageRange(72, this)">3 дня</button>
                <button onclick="setStageRange(168, this)">7 дней</button>
                <button onclick="setStageRange(720, this)">30 дней</button>
              </div>
              <button class="btn btn-outline btn-icon" onclick="loadStageStats()" title="Обновить"><i data-ico="refresh"></i></button>
            </div>
          </div>
          <div class="hero-figure">
            <div class="hero-value"><span id="smNow">0</span><span class="hero-unit">чел</span></div>
            <div class="hero-caption" id="smNowSub">на трибуне сейчас</div>
          </div>
          <div class="hero-rings" id="heroRings"></div>
        </div>
        <div class="hero-side" id="stageMini"></div>
      </div>

      <div class="kpi-row" id="stageKpi"></div>

      <div class="dash-grid">
        <div class="panel panel-wide">
          <div class="panel-head">
            <div><h3><i data-ico="chartArea"></i> Поток людей по часам</h3>
              <p class="panel-sub">пришло и ушло за каждый час периода</p></div>
            <div class="legend"><span class="lg lg-in">пришло</span><span class="lg lg-out">ушло</span></div>
          </div>
          <div id="stageChart" class="chart"></div>
          <div id="stageChartX" class="chart-x"></div>
        </div>
        <div class="panel">
          <div class="panel-head"><div><h3><i data-ico="activityAlt"></i> Заполненность</h3>
            <p class="panel-sub" id="stageSparkSub">средняя по замерам</p></div></div>
          <div id="stageSparkWrap"></div>
        </div>
      </div>

      <div class="dash-grid">
        <div class="panel panel-wide">
          <div class="panel-head"><div><h3><i data-ico="hourglass3"></i> Сессии трибуны</h3>
            <p class="panel-sub">непрерывный заход людей: длительность, пик, темп</p></div>
            <span class="badge b-soft" id="sessionsBadge">0</span></div>
          <div id="stageSessions" class="session-list"></div>
        </div>
        <div class="panel">
          <div class="panel-head"><div><h3><i data-ico="layers3"></i> По профилям</h3>
            <p class="panel-sub">пришло и ушло за период</p></div></div>
          <div id="stageProfiles" class="profile-list"></div>
          <div class="panel-split"></div>
          <div class="panel-head"><div><h3><i data-ico="pulse2"></i> Активность</h3></div></div>
          <div id="stageActivity" class="activity-list"></div>
        </div>
      </div>

      <div class="dash-grid">
        <div class="panel">
          <div class="panel-head"><div><h3><i data-ico="radarSweep"></i> Последний замер</h3>
            <p class="panel-sub" id="stageFlowSub">—</p></div></div>
          <div class="flow" id="stageFlow">
            <div class="flow-col"><h4><i data-ico="arrowDownRight"></i> Пришли</h4><div id="flowIn" class="muted">—</div></div>
            <div class="flow-col"><h4><i data-ico="arrowUpRight"></i> Ушли</h4><div id="flowOut" class="muted">—</div></div>
          </div>
          <div class="flow-now">
            <div class="fn-label">Сейчас на трибуне</div>
            <div class="fn-value" id="flowNow">—</div>
            <div class="fn-bar"><span id="flowNowBar" style="width:0%"></span></div>
            <div class="fn-foot" id="flowNowFoot">—</div>
          </div>
        </div>
        <div class="panel">
          <div class="panel-head"><div><h3><i data-ico="flame"></i> Рекорды периода</h3></div></div>
          <div id="stageRecords" class="record-list"></div>
        </div>
        <div class="panel">
          <div class="panel-head"><div><h3><i data-ico="info"></i> Как читать</h3></div></div>
          <ul class="hint-list">
            <li><b>Сессия</b> — пока на трибуне есть люди. Пауза 15 мин закрывает сессию.</li>
            <li><b>Пришло / ушло</b> — по разнице участников между замерами одной сессии.</li>
            <li><b>Темп</b> — новые люди в минуту, считается по длительности сессии.</li>
            <li><b>Оборот</b> — сколько людей сменилось на одного зрителя.</li>
          </ul>
        </div>
      </div>
      </div>
    </section>

    <!-- ---------- История ---------- -->
    <section id="tab-history" class="tab-section">
      <div class="page-head">
        <div><h1><i data-ico="historyClock"></i> История парсингов</h1>
          <p>Каждый запуск: кто, когда, сколько на трибуне и что изменилось</p></div>
      </div>
      <div class="black-card pad">
        <div class="head-row">
          <div class="card-label">Все запуски</div>
          <div class="row-actions" style="gap:8px">
            <button class="btn btn-outline" onclick="loadHistory()"><i data-ico="refreshCw"></i> Обновить</button>
            <button class="btn btn-outline" onclick="downloadHistoryCsv()"><i data-ico="fileCsv"></i> CSV</button>
          </div>
        </div>
        <div id="historyList" class="list-box" style="max-height:none"></div>
      </div>
    </section>

    <!-- ---------- Пользователи (админ) ---------- -->
    <section id="tab-users" class="tab-section">
      <div class="page-head">
        <div><h1><i data-ico="userGroup"></i> Пользователи</h1>
          <p>Профили, IP, сессии, баны и лимиты — только для админа</p></div>
      </div>
      <div class="black-card pad">
        <div class="head-row" style="align-items:flex-start">
          <div class="card-label">Список пользователей</div>
          <div class="head-tools">
            <input type="text" id="userSearch" class="input-field search-sm" placeholder="Поиск по логину или ID" oninput="renderUsers()">
            <div class="segmented" id="userFilterSeg">
              <button class="active" onclick="setUserFilter('all', this)">Все</button>
              <button onclick="setUserFilter('active', this)">Активные</button>
              <button onclick="setUserFilter('banned', this)">Забаненные</button>
            </div>
            <button onclick="loadAdminUsers()" class="btn btn-outline btn-icon" title="Обновить"><i data-ico="refreshCw"></i></button>
          </div>
        </div>
        <div class="metrics" id="adminUserMetrics" style="margin-bottom:16px">
          <div class="metric"><div class="metric-label"><i data-ico="userGroup"></i> Всего</div><div class="metric-value" id="auTotal">0</div></div>
          <div class="metric"><div class="metric-label"><i data-ico="signal"></i> Онлайн</div><div class="metric-value" id="auOnline">0</div><div class="metric-sub">активных сессий</div></div>
          <div class="metric"><div class="metric-label"><i data-ico="userBan"></i> Забанены</div><div class="metric-value" id="auBanned">0</div></div>
          <div class="metric"><div class="metric-label"><i data-ico="radarSweep"></i> Парсингов 24ч</div><div class="metric-value" id="auParses24">0</div></div>
          <div class="metric"><div class="metric-label"><i data-ico="calendar2"></i> Парсингов 7д</div><div class="metric-value" id="auParses7">0</div></div>
        </div>
        <div id="usersList" class="list-box" style="max-height:none"></div>
      </div>
    </section>

    <!-- ---------- Токены (админ) ---------- -->
    <section id="tab-tokens" class="tab-section">
      <div class="page-head">
        <div><h1><i data-ico="keyRound"></i> Токены и слоты</h1>
          <p>Подключение аккаунтов Discord и проверка их состояния</p></div>
      </div>
      <div class="grid-2">
        <div class="black-card pad">

          <form id="tokenForm">
            <div class="input-group">
              <label for="tokLabel">Метка (необязательно)</label>
              <input type="text" id="tokLabel" class="input-field" placeholder="Например: основной аккаунт">
            </div>
            <div class="input-group">
              <label for="tokValue">Токен аккаунта Discord</label>
              <input type="password" id="tokValue" class="input-field mono" placeholder="Токен" required>
            </div>
            <button type="submit" id="addTokBtn" class="btn btn-primary btn-block"><i data-ico="shieldCheck"></i> Проверить и добавить</button>
          </form>
        </div>
        <div class="black-card pad">
          <div class="head-row">
            <h2><i data-ico="serverStack"></i> Слоты</h2>
            <div class="head-right">
              <span class="hs ok sm"><b id="tokCount">0 / 0</b><span>рабочих</span></span>
              <button onclick="verifyAllTokens()" class="btn btn-outline"><i data-ico="shield2"></i> Проверить все</button>
            </div>
          </div>
          <div id="tokensList" class="list-box"></div>
        </div>
      </div>
    </section>

    <!-- ---------- Статистика (админ) ---------- -->
    <section id="tab-stats" class="tab-section">
      <div class="page-head">
        <div><h1><i data-ico="gauge3"></i> Статистика системы</h1>
          <p>Пользователи, токены, парсинги и последние события</p></div>
      </div>
      <div class="grid-3" style="margin-bottom:18px">
        <div class="black-card pad stat-card">
          <div class="label">Пользователей</div>
          <div class="value" id="statUsersCount">0</div>
        </div>
        <div class="black-card pad stat-card">
          <div class="label">Рабочие токены</div>
          <div class="value" id="statTokensValid">0 / 0</div>
        </div>
        <div class="black-card pad stat-card">
          <div class="label">Сессии / парсинги</div>
          <div class="value" id="statSessionsParses">0 / 0</div>
        </div>
      </div>
      <div class="black-card pad" style="margin-bottom:16px">
        <div class="head-row"><h2><i data-ico="chartLine"></i> Парсинги за неделю</h2></div>
        <div id="statsDaysBox" class="chart"></div>
        <div id="statsDaysX" class="chart-x"></div>
      </div>
      <div class="grid-3" style="margin-bottom:16px">
        <div class="black-card pad">
          <div class="head-row"><h2><i data-ico="medal"></i> Топ по парсингам</h2></div>
          <div id="statsTopUsers" class="list-box"></div>
        </div>
        <div class="black-card pad">
          <div class="head-row"><h2><i data-ico="shieldX"></i> Забаненные</h2></div>
          <div id="statsBannedBox" class="list-box"></div>
        </div>
        <div class="black-card pad">
          <div class="head-row"><h2><i data-ico="pulse2"></i> Активность</h2></div>
          <div id="statsActivityBox" class="list-box"></div>
        </div>
      </div>
      <div class="black-card pad">
        <div class="head-row"><h2><i data-ico="database2"></i> Сводка</h2></div>
        <div id="statsSummaryBox" class="list-box"></div>
      </div>
    </section>

  </main>
</div>

<!-- ================= МОДАЛКА ПРОФИЛЯ ================= -->
<div id="profileModal" style="display:none;position:fixed;inset:0;z-index:9800;background:rgba(4,5,8,.72);backdrop-filter:blur(6px);padding:24px;overflow:auto">
  <div class="black-card" style="max-width:620px;margin:6vh auto;padding:24px;position:relative">
    <button onclick="closeProfile()" class="btn btn-outline btn-icon" style="position:absolute;right:16px;top:16px" title="Закрыть"><i data-ico="close"></i></button>
    <div id="profileModalBody"></div>
  </div>
</div>

<canvas id="fxLayer" aria-hidden="true"></canvas>
<div id="scrollBar" aria-hidden="true"></div>

<div id="toastWrap" class="toast-wrap"></div>

    <script>
    /* =========================================================================
       PARSER — живой фон (частицы + параллакс) */
(function () {
    const cv = document.getElementById('fxLayer');
    if (!cv) return;
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)');
    let ctx = null, W = 0, H = 0, parts = [], raf = 0, mx = 0, my = 0, tx = 0, ty = 0;

    function lite() {
        return reduce.matches || document.documentElement.dataset.fx === 'lite';
    }

    function resize() {
        const dpr = Math.min(2, window.devicePixelRatio || 1);
        W = cv.clientWidth || window.innerWidth;
        H = cv.clientHeight || window.innerHeight;
        cv.width = Math.floor(W * dpr); cv.height = Math.floor(H * dpr);
        ctx = cv.getContext('2d');
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
        const count = lite() ? 0 : Math.min(70, Math.round((W * H) / 26000));
        parts = Array.from({ length: count }, () => ({
            x: Math.random() * W, y: Math.random() * H,
            r: 0.6 + Math.random() * 1.8,
            vx: (Math.random() - 0.5) * 0.16,
            vy: -0.06 - Math.random() * 0.22,
            a: 0.12 + Math.random() * 0.35,
            d: 0.2 + Math.random() * 0.8
        }));
    }

    function tick() {
        if (!ctx) return;
        ctx.clearRect(0, 0, W, H);
        mx += (tx - mx) * 0.04; my += (ty - my) * 0.04;
        for (const p of parts) {
            p.x += p.vx; p.y += p.vy;
            if (p.y < -6) { p.y = H + 6; p.x = Math.random() * W; }
            if (p.x < -6) p.x = W + 6; else if (p.x > W + 6) p.x = -6;
            const px = p.x + mx * p.d * 14, py = p.y + my * p.d * 14;
            const g = ctx.createRadialGradient(px, py, 0, px, py, p.r * 5);
            g.addColorStop(0, 'rgba(150,170,255,' + p.a + ')');
            g.addColorStop(1, 'rgba(150,170,255,0)');
            ctx.fillStyle = g;
            ctx.beginPath(); ctx.arc(px, py, p.r * 5, 0, 6.2832); ctx.fill();
        }
        raf = requestAnimationFrame(tick);
    }

    function start() {
        cancelAnimationFrame(raf);
        resize();
        if (!lite() && parts.length) raf = requestAnimationFrame(tick);
        else if (ctx) ctx.clearRect(0, 0, W, H);
    }

    window.addEventListener('resize', start, { passive: true });
    window.addEventListener('pointermove', function (e) {
        tx = (e.clientX / window.innerWidth - 0.5) * 2;
        ty = (e.clientY / window.innerHeight - 0.5) * 2;
    }, { passive: true });
    if (reduce.addEventListener) reduce.addEventListener('change', start);
    window.PFx = { start: start };
    start();
})();

/* PARSER — прогресс прокрутки и «живая» шапка */
(function () {
    var bar = document.getElementById('scrollBar');
    var top = document.querySelector('.topbar');
    var nav = document.querySelector('.nav-tabs');
    function navPill() {
        if (!nav) return;
        var act = nav.querySelector('.tab-btn.active');
        if (!act || !act.offsetWidth) { nav.classList.remove('has-pill'); return; }
        var x = act.offsetLeft - nav.scrollLeft;
        nav.style.setProperty('--pill-x', x + 'px');
        nav.style.setProperty('--pill-w', act.offsetWidth + 'px');
        nav.classList.add('has-pill');
    }
    function navHint() {
        if (!nav) return;
        var max = nav.scrollWidth - nav.clientWidth;
        nav.classList.toggle('can-scroll', max > 8);
        nav.style.setProperty('--navP', max > 0 ? (nav.scrollLeft / max) : 0);
        var act = nav.querySelector('.tab-btn.active');
        if (act && max > 8 && !nav.dataset.touched) {
            nav.scrollLeft = Math.max(0, act.offsetLeft - (nav.clientWidth - act.offsetWidth) / 2);
            nav.dataset.touched = '1';
            nav.style.setProperty('--navP', max > 0 ? (nav.scrollLeft / max) : 0);
        }
        navPill();
    }
    window.navPill = navPill;

    /* счётчики в меню: пустые — приглушены, при изменении — «пружинка» */
    var _countSeen = {};
    window.syncNavCounts = function () {
        if (!nav) return;
        nav.querySelectorAll('.count[id]').forEach(function (el) {
            var val = (el.textContent || '').trim();
            el.classList.toggle('is-zero', val === '0' || val === '' || val === '—');
            if (val !== '' && _countSeen[el.id] !== undefined && _countSeen[el.id] !== val) {
                el.classList.remove('pop');
                void el.offsetWidth;
                el.classList.add('pop');
            }
            _countSeen[el.id] = val;
        });
        navPill();
    };
    if (nav) {
        new MutationObserver(function () { window.syncNavCounts(); })
            .observe(nav, { childList: true, subtree: true, characterData: true });
        setTimeout(function () { window.syncNavCounts(); }, 120);
    }
    if (nav) {
        nav.addEventListener('pointerdown', function () { nav.dataset.touched = '1'; }, { passive: true });
        nav.addEventListener('scroll', navHint, { passive: true });
        window.addEventListener('resize', navHint);
        setTimeout(navHint, 60);
        nav.addEventListener('click', function (e) {
            var b = e.target.closest ? e.target.closest('.tab-btn') : null;
            if (b && nav.scrollWidth > nav.clientWidth) {
                b.scrollIntoView({ inline: 'center', block: 'nearest', behavior: 'smooth' });
            }
        });
    }
    function onScroll() {
        var h = document.documentElement.scrollHeight - window.innerHeight;
        var p = h > 0 ? Math.min(1, window.scrollY / h) : 0;
        if (bar) bar.style.transform = 'scaleX(' + p + ')';
        var y = window.scrollY;
        if (top) top.classList.toggle('is-scrolled', y > 8);
        if (nav) nav.classList.toggle('is-stuck', y > 40);
    }
    window.addEventListener('scroll', onScroll, { passive: true });
    onScroll();
})();

/* PARSER — клиентская логика
       ========================================================================= */
    let state = { current_user: null, slots: [], accounts: [], profiles: [], whitelist: [], blacklist: [] };
    let adminUsers = [];

    /* ---------- утилиты ---------- */
    function esc(s) {
        return String(s == null ? '' : s).replace(/[&<>"']/g, c => (
            { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
        ));
    }
    function ico(name, cls) { return window.PIcon ? window.PIcon(name, cls || 'ico') : ''; }
    function hydrate(el) { if (window.PIcons) window.PIcons(el || document); }
    function initials(name) {
        const s = String(name || '?').trim();
        return (s.slice(0, 2) || '?').toUpperCase();
    }
    function fmtDate(ts) {
        if (!ts) return '—';
        return new Date(ts * 1000).toLocaleString('ru-RU', { dateStyle: 'short', timeStyle: 'short' });
    }
    function shortUa(ua) {
        if (!ua) return '—';
        const m = /(Edg|Chrome|Firefox|Safari|OPR)\/[\d.]+/.exec(ua);
        const os = /Windows/.test(ua) ? 'Windows' : /Android/.test(ua) ? 'Android'
            : /iPhone|iPad/.test(ua) ? 'iOS' : /Mac OS/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : '';
        return [m ? m[0].split('/')[0] : '', os].filter(Boolean).join(' · ') || '—';
    }

    /* ---------- уведомления ---------- */
    function toast(msg, type = 'ok') {
        const w = document.getElementById('toastWrap');
        const el = document.createElement('div');
        el.className = 'toast ' + type;
        const ic = type === 'err' ? 'alertOctagon' : (type === 'info' ? 'help' : 'checkCircle');
        el.innerHTML = '<span class="toast-ico">' + ico(ic) + '</span><span class="toast-msg">' + esc(msg) + '</span><span class="toast-bar"></span>';
        w.appendChild(el);
        if (w.children.length > 3) w.firstElementChild.remove();
        setTimeout(() => {
            el.style.opacity = '0';
            el.style.transform = 'translateX(20px)';
            setTimeout(() => el.remove(), 260);
        }, 3200);
    }

    function showAuthError(msg) {
        const box = document.getElementById('authError');
        if (!msg) { box.classList.remove('show'); box.textContent = ''; return; }
        box.textContent = msg;
        box.classList.add('show');
    }

    /* ---------- экраны ---------- */
    function setAuthMode(mode) {
        const isLogin = mode === 'login';
        document.getElementById('modeLoginBtn').classList.toggle('active', isLogin);
        document.getElementById('modeRegisterBtn').classList.toggle('active', !isLogin);
        document.getElementById('loginForm').style.display = isLogin ? 'block' : 'none';
        document.getElementById('registerForm').style.display = isLogin ? 'none' : 'block';
        showAuthError('');
    }
    function showAuth() {
        document.getElementById('authView').style.display = 'flex';
        document.getElementById('dashboardView').classList.remove('on');
    }
    function showDash() {
        document.getElementById('authView').style.display = 'none';
        document.getElementById('dashboardView').classList.add('on');
    }

    /* ---------- api ---------- */
    let recovering = null;

    async function api(url, opts = {}) {
        const r = await fetch(url, {
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
            ...opts
        });
        if (r.status === 401) {
            // Сессия на сервере могла пропасть (перезапуск, другой процесс) —
            // не выкидываем сразу, а один раз пробуем восстановить по /api/session.
            let restored = false;
            if (!url.startsWith('/api/session')) {
                if (!recovering) {
                    recovering = fetch('/api/session', { method: 'POST', credentials: 'same-origin' })
                        .then(x => x.ok)
                        .catch(() => false)
                        .finally(() => { recovering = null; });
                }
                restored = await recovering;
            }
            if (restored) {
                return api(url, opts);
            }
            showAuth();
            let detail = '';
            try { detail = (await r.json()).detail || ''; } catch (_) {}
            throw new Error(detail || 'Требуется вход');
        }
        const raw = await r.text();
        let data = {};
        try { data = raw ? JSON.parse(raw) : {}; }
        catch (_) { throw new Error(`Ошибка сервера (${r.status})`); }
        if (!r.ok) {
            const d = data.detail;
            throw new Error(typeof d === 'string' ? d : `Ошибка запроса (${r.status})`);
        }
        return data;
    }

    /* ---------- пароль: показать / надёжность ---------- */
    document.querySelectorAll('.pw-toggle').forEach(btn => {
        btn.addEventListener('click', () => {
            const inp = document.getElementById(btn.dataset.pw);
            const show = inp.type === 'password';
            inp.type = show ? 'text' : 'password';
            btn.innerHTML = ico(show ? 'eyeOff' : 'eye');
        });
    });

    function scorePassword(pw) {
        if (!pw) return 0;
        let s = 0;
        if (pw.length >= 8) s++;
        if (pw.length >= 12) s++;
        if (/[A-Za-zА-Яа-яЁё]/.test(pw) && /\d/.test(pw)) s++;
        if (/[^A-Za-zА-Яа-яЁё0-9]/.test(pw) || (pw.length >= 16)) s++;
        return Math.min(4, s);
    }
    function bindMeter(inputId, meterId, textId) {
        const inp = document.getElementById(inputId);
        const meter = document.getElementById(meterId);
        const text = document.getElementById(textId);
        const labels = ['Надёжность пароля', 'Слабый', 'Средний', 'Хороший', 'Надёжный'];
        inp.addEventListener('input', () => {
            const s = scorePassword(inp.value);
            meter.dataset.score = s;
            text.textContent = labels[s];
        });
    }
    bindMeter('regPassword', 'pwMeter', 'pwText');
    bindMeter('newPw', 'pwMeter2', 'pwText2');

    /* ---------- вход / регистрация ---------- */
    document.getElementById('loginForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        showAuthError('');
        const username = document.getElementById('loginUsername').value.trim();
        const password = document.getElementById('loginPassword').value;
        const btn = document.getElementById('loginBtn');
        btn.disabled = true;
        try {
            await api('/api/login', { method: 'POST', body: JSON.stringify({ username, password }) });
            showDash();
            toast('Вход выполнен');
            await loadState();
        } catch (err) {
            showAuthError(err.message);
        } finally { btn.disabled = false; }
    });

    document.getElementById('registerForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        showAuthError('');
        const username = document.getElementById('regUsername').value.trim();
        const password = document.getElementById('regPassword').value;
        const password2 = document.getElementById('regPassword2').value;
        if (password !== password2) { showAuthError('Пароли не совпадают.'); return; }
        const btn = document.getElementById('regBtn');
        btn.disabled = true;
        try {
            const res = await api('/api/register', { method: 'POST', body: JSON.stringify({ username, password }) });
            showDash();
            toast('Аккаунт создан · ваш ID: ' + res.account_id);
            await loadState();
        } catch (err) {
            showAuthError(err.message);
        } finally { btn.disabled = false; }
    });

    async function logout() {
        try { await fetch('/api/logout', { method: 'POST' }); } catch (_) {}
        showAuth();
    }

    /* ---------- загрузка состояния ---------- */
    async function loadState() {
        try {
            state = await api('/api/state');
        } catch (_) { return; }
        showDash();
        renderAll();
        if (state.current_user?.role === 'admin') {
            await Promise.all([loadAdminUsers(), loadAdminStats()]);
        }
    }

    let _lastTabIndex = 0;
    function switchTab(tabId, btn) {
        const tabs = Array.from(document.querySelectorAll('.tab-btn'));
        const idx = Math.max(0, tabs.indexOf(btn));
        const dir = idx >= _lastTabIndex ? 'right' : 'left';
        _lastTabIndex = idx;

        document.querySelectorAll('.tab-section').forEach(s => {
            s.classList.remove('active');
            s.removeAttribute('data-dir');
        });
        tabs.forEach(b => b.classList.remove('active'));
        const sec = document.getElementById(tabId);
        if (!sec) return;
        sec.setAttribute('data-dir', dir);
        sec.classList.add('active');
        if (btn) {
            btn.classList.add('active');
            btn.scrollIntoView({ block: 'nearest', inline: 'center', behavior: 'smooth' });
        } else {
            tabs.forEach(b => b.classList.toggle('active', b.dataset.tab === tabId));
        }
        if (window.navPill) requestAnimationFrame(navPill);
        setTimeout(() => { if (window.navPill) navPill(); }, 420);

        if (tabId === 'tab-stats') loadAdminStats();
        if (tabId === 'tab-users') loadAdminUsers();
        if (tabId === 'tab-me') loadMySessions();
        if (tabId === 'tab-stage' && (state.current_user || {}).role === 'admin') {
            loadStageStats();
            loadWatchProfiles();
        }
        if (tabId === 'tab-history') loadHistory();
        window.scrollTo({ top: 0, behavior: 'smooth' });
    }

    /* ---------- отрисовка ---------- */
    function renderAll() {
        const u = state.current_user || {};
        const isAdmin = u.role === 'admin';

        document.getElementById('myAvatar').textContent = initials(u.username);
        document.getElementById('myName').textContent = u.username || '—';
        document.getElementById('myUid').textContent = u.account_id ? '#' + u.account_id : '';
        const outEmpty = document.getElementById('outEmpty');
        if (outEmpty) outEmpty.style.display = (document.getElementById('parseOut').value || '').trim() ? 'none' : 'grid';

        const badge = document.getElementById('userBadge');
        badge.textContent = u.role || 'user';
        badge.className = 'badge ' + (isAdmin ? 'b-admin' : 'b-role');

        document.getElementById('adminUsersTab').style.display = isAdmin ? 'inline-flex' : 'none';
        document.getElementById('adminTokensTab').style.display = isAdmin ? 'inline-flex' : 'none';
        document.getElementById('adminStatsTab').style.display = isAdmin ? 'inline-flex' : 'none';

        // статистика трибуны — пока только для админа, остальным заглушка «в разработке»
        const stageBtn = document.getElementById('stageTabBtn');
        if (stageBtn) {
            stageBtn.querySelector('.count-soon').textContent = isAdmin ? 'beta' : 'в разработке';
            stageBtn.classList.toggle('tab-soon', !isAdmin);
        }
        const locked = document.getElementById('stageLocked');
        const live = document.getElementById('stageLive');
        if (locked && live) {
            locked.style.display = isAdmin ? 'none' : 'block';
            live.style.display = isAdmin ? 'block' : 'none';
        }

        document.getElementById('countProfiles').textContent = state.profiles.length;
        const pc = document.getElementById('profCount'), pr = document.getElementById('profReady');
        if (pc) pc.textContent = state.profiles.length;
        if (pr) pr.textContent = state.profiles.length;
        const pcb = document.getElementById('profCountBadge');
        if (pcb) pcb.textContent = state.profiles.length;
        document.getElementById('countTokens').textContent = state.accounts.length;

        const selSlot = document.getElementById('selectSlot');
        selSlot.innerHTML = state.slots.length
            ? state.slots.map(s => `<option value="${esc(s.id)}">Слот #${s.slot_number} — ${s.active ? 'активен' : 'неактивен'}</option>`).join('')
            : '<option value="">— Нет слотов —</option>';

        const selProf = document.getElementById('selectProfile');
        selProf.innerHTML = state.profiles.length
            ? state.profiles.map(p => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join('')
            : '<option value="">— Профилей пока нет —</option>';
        updatePreview();

        renderProfiles();

        const wlc = document.getElementById('wlCount'), blc = document.getElementById('blCount');
        if (wlc) wlc.textContent = state.whitelist.length;
        if (blc) blc.textContent = state.blacklist.length;
        const ws = document.getElementById('wlStat'), bs = document.getElementById('blStat');
        if (ws) ws.textContent = state.whitelist.length;
        if (bs) bs.textContent = state.blacklist.length;
        document.getElementById('wlChips').innerHTML = state.whitelist.length
            ? state.whitelist.map((id, i) => `<div class="chip wl" style="--i:${i}"><span>${esc(id)}</span><button onclick="delListId('whitelist','${esc(id)}')" aria-label="Удалить">${ico('x')}</button></div>`).join('')
            : `<div class="chips-empty">${ico('shieldCheck')}<span>Белый список пуст</span></div>`;
        document.getElementById('blChips').innerHTML = state.blacklist.length
            ? state.blacklist.map((id, i) => `<div class="chip bl" style="--i:${i}"><span>${esc(id)}</span><button onclick="delListId('blacklist','${esc(id)}')" aria-label="Удалить">${ico('x')}</button></div>`).join('')
            : `<div class="chips-empty">${ico('shieldX')}<span>Чёрный список пуст</span></div>`;

        if (isAdmin) {
            const tokBox = document.getElementById('tokensList');
            tokBox.className = 'pcard-grid';
            tokBox.innerHTML = state.accounts.length
                ? state.accounts.map((acc, i) => {
                    const ok = acc.status === 'valid';
                    return `<div class="pcard token ${ok ? 'is-ok' : 'is-bad'}" style="--i:${i}">
                        <div class="tk-top">
                            <div class="pcard-ico">${ico('keyRound')}</div>
                            <div class="tk-name">
                                <b>Слот #${acc.slot_number ?? '—'}</b>
                                <span>${esc(acc.label || 'без метки')}</span>
                            </div>
                            <span class="status-pill ${ok ? 'ok' : 'bad'}"><span class="sp-dot"></span>${ok ? 'работает' : 'не работает'}</span>
                        </div>
                        <div class="tk-rows">
                            <div class="tk-row"><span class="tk-k">аккаунт</span><span class="tk-v">${esc(acc.username || '—')}</span></div>
                            <div class="tk-row"><span class="tk-k">токен</span><span class="tk-v mono">${esc(acc.masked_token || '—')}</span></div>
                        </div>
                        <div class="tk-foot">
                            <button class="btn btn-outline btn-xs" onclick="verifyOne('${esc(acc.id)}')">${ico('shield2')} Проверить</button>
                            <button class="icon-act danger" title="Удалить" onclick="delToken('${esc(acc.id)}')">${ico('trash')}</button>
                        </div>
                    </div>`;
                }).join('')
                : `<div class="empty-state">${ico('keyRound')}<b>Нет подключённых токенов</b><span>Добавьте токен в форме слева</span></div>`;
            PIcons(tokBox);
            const tkc = document.getElementById('tokCount');
            if (tkc) tkc.textContent = state.accounts.filter(a => a.status === 'valid').length + ' / ' + state.accounts.length;
        }

        renderMe();
    }

    function renderMe() {
        const u = state.current_user || {};
        document.getElementById('meAvatar').textContent = initials(u.username);
        document.getElementById('meName').textContent = u.username || '—';
        document.getElementById('meId').textContent = 'ID: ' + (u.account_id || '—');
        const role = document.getElementById('meRole');
        role.textContent = u.role || 'user';
        role.className = 'badge ' + (u.role === 'admin' ? 'b-admin' : 'b-role');
        document.getElementById('meCreated').textContent = u.created_at ? fmtDate(u.created_at) : '—';
        document.getElementById('meLastLogin').textContent = u.last_login_at ? fmtDate(u.last_login_at) : '—';
        document.getElementById('meIp').textContent = u.ip || '—';
        document.getElementById('meProfiles').textContent = state.profiles.length;
        document.getElementById('meParses').textContent = u.parses_count || 0;
        const created = u.created_at ? new Date(String(u.created_at).replace(' ', 'T')) : null;
        const okDate = created && !isNaN(created.getTime());
        const days = okDate ? Math.max(0, Math.round((Date.now() - created.getTime()) / 86400000)) : 0;
        if (okDate) countTo('meDays', days);
        else {
            const md = document.getElementById('meDays');
            if (md) md.textContent = '—';
            const lbl = md && md.nextElementSibling;
            if (lbl) lbl.textContent = 'дата неизвестна';
        }
        const box = document.getElementById('mySessions');
        if (box && box.querySelectorAll('.row-card').length) countTo('meSessCount', box.querySelectorAll('.row-card').length);
        if (box && !box.querySelector('.row-card')) { const mc = document.getElementById('meSessCount'); if (mc) mc.textContent = '0'; }
    }

    function openProfile() { switchTab('tab-me', document.querySelector('[data-tab="tab-me"]')); }

    async function loadMySessions() {
        const box = document.getElementById('mySessions');
        try {
            const r = await api('/api/me/sessions');
            box.innerHTML = r.sessions.length
                ? r.sessions.map(s => `
                    <div class="row-card">
                        <div class="row-main">
                            <div class="row-title">${esc(s.ip)} ${s.current ? '<span class="badge b-on">эта сессия</span>' : ''}</div>
                            <div class="row-sub">${esc(shortUa(s.ua))} · вход ${fmtDate(s.created)}</div>
                        </div>
                    </div>`).join('')
                : '<div class="empty">Нет активных сессий</div>';
            countTo('meSessCount', r.sessions.length);
        } catch (_) { box.innerHTML = '<div class="empty">Не удалось загрузить</div>'; }
    }

    /* ---------- админ: пользователи ---------- */
    async function loadAdminUsers() {
        try {
            const r = await api('/api/admin/users');
            adminUsers = r.users;
            document.getElementById('countUsers').textContent = adminUsers.length;
            renderUsers();
            loadAdminOverview();
        } catch (_) {}
    }

    async function loadAdminOverview() {
        try {
            const o = await api('/api/admin/overview');
            const set = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = fmtNum(v); };
            set('auTotal', o.users_total);
            set('auOnline', o.sessions_total);
            set('auBanned', o.users_banned);
            set('auParses24', o.parses_24h);
            set('auParses7', o.parses_7d);
            const box = document.getElementById('statsDaysBox');
            if (box) {
                const max = Math.max(1, ...o.days.map(d => d.parses));
                box.innerHTML = o.days.map(d => `
                    <div class="bar-wrap"><div class="tip">${esc(d.label)} · парсингов ${d.parses} · новых ${d.users}</div>
                    <div class="bar" style="height:${Math.max(Math.round(d.parses / max * 100), 2)}%"></div></div>`).join('');
                const x = document.getElementById('statsDaysX');
                if (x) x.innerHTML = o.days.map(d => `<span>${esc(d.label)}</span>`).join('');
            }
            const top = document.getElementById('statsTopUsers');
            if (top) {
                top.innerHTML = (o.top_users && o.top_users.length)
                    ? o.top_users.map((u, i) => `<div class="row-card"><div class="row-main">
                        <div class="row-title"><span class="rank">${i + 1}</span> ${esc(u.user)}</div>
                        <div class="row-sub">${u.parses} парсингов</div></div></div>`).join('')
                    : '<div class="empty"><h4>Пока нет парсингов</h4></div>';
            }
            const banned = document.getElementById('statsBannedBox');
            if (banned) {
                banned.innerHTML = (o.banned && o.banned.length)
                    ? o.banned.map(b => `<div class="row-card"><div class="row-main">
                        <div class="row-title">${esc(b.username)} <span class="badge-status banned">${ico('userBan')} бан</span></div>
                        <div class="row-sub">${esc(b.ban_reason || 'без причины')} · ${fmtDate(b.banned_at)}</div></div></div>`).join('')
                    : '<div class="empty"><div class="empty-ico">' + ico('shieldCheck') + '</div><h4>Забаненных нет</h4></div>';
            }
        } catch (_) {}
    }

    let userFilter = 'all';
    function setUserFilter(f, btn) {
        userFilter = f;
        document.querySelectorAll('#userFilterSeg button').forEach(b => b.classList.remove('active'));
        if (btn) btn.classList.add('active');
        renderUsers();
    }

    function renderUsers() {
        const q = (document.getElementById('userSearch').value || '').trim().toLowerCase();
        let list = adminUsers.filter(u =>
            !q || u.username.toLowerCase().includes(q) || String(u.account_id).toLowerCase().includes(q));
        if (userFilter === 'banned') list = list.filter(u => u.banned);
        if (userFilter === 'active') list = list.filter(u => !u.banned);
        document.getElementById('countUsers').textContent = adminUsers.length;

        document.getElementById('usersList').innerHTML = list.length
            ? list.map((u, i) => `
                <div class="row-card clickable user-row ${u.banned ? 'banned' : ''}" style="animation:fadeUp .35s var(--spring) both;animation-delay:${Math.min(i * 30, 240)}ms" onclick="openUserCard('${esc(u.username)}')">
                    <div class="u-av">${esc(initials(u.username))}</div>
                    <div class="row-main">
                        <div class="row-title user-name">${esc(u.username)}
                            <span class="badge ${u.role === 'admin' ? 'b-admin' : 'b-role'}">${esc(u.role)}</span>
                            <span class="badge mono">ID ${esc(u.account_id)}</span>
                            ${u.banned ? `<span class="badge-status banned">${ico('userBan')} забанен</span>` : ''}
                            ${u.sessions ? `<span class="badge-status ok">${ico('signal')} ${u.sessions} сесс.</span>` : ''}
                            ${u.parse_limit ? `<span class="badge-status limited">${ico('gauge3')} лимит ${u.parse_limit}</span>` : ''}
                        </div>
                        <div class="row-sub">IP ${esc(u.last_ip || '—')} · вход ${fmtDate(u.last_login_at)} · парсингов ${u.parses_count}${u.last_parse_at ? ' · последний ' + fmtDate(u.last_parse_at) : ''}</div>
                        ${u.banned && u.ban_reason ? `<div class="row-sub" style="color:rgb(var(--bad-rgb))">Причина: ${esc(u.ban_reason)}</div>` : ''}
                    </div>
                    <div class="chev">${ico('chevronRight')}</div>
                </div>`).join('')
            : `<div class="empty"><div class="empty-ico">${ico('userGroup')}</div><h4>${userFilter === 'banned' ? 'Забаненных нет' : 'Пользователей нет'}</h4><p>Здесь появятся все, кто зарегистрировался в панели.</p></div>`;
        PIcons(document.getElementById('usersList'));
    }

    function closeProfile() { document.getElementById('profileModal').style.display = 'none'; }

    async function openUserCard(username) {
        const modal = document.getElementById('profileModal');
        const body = document.getElementById('profileModalBody');
        body.innerHTML = `
            <div class="skel-card">
                <div class="skeleton" style="height:56px;width:56px;border-radius:18px"></div>
                <div style="flex:1"><div class="skeleton" style="height:16px;width:40%;margin-bottom:8px"></div>
                <div class="skeleton" style="height:12px;width:25%"></div></div>
            </div>
            <div class="skeleton" style="height:90px;margin:16px 0"></div>
            <div class="skeleton" style="height:150px"></div>`;
        modal.style.display = 'block';
        try {
            const u = await api('/api/admin/user/' + encodeURIComponent(username));
            const st = u.banned
                ? `<span class="badge-status banned">${ico('ban')} забанен${u.banned_at ? ' · ' + fmtDate(u.banned_at) : ''}</span>`
                : `<span class="badge-status ok">${ico('shieldCheck')} активен</span>`;
            body.innerHTML = `
                <div class="ucard-head">
                    <span class="avatar xl ${u.banned ? 'banned' : ''}">${esc(initials(u.username))}</span>
                    <div class="ucard-id">
                        <div class="ucard-name">${esc(u.username)}</div>
                        <div class="ucard-sub"><span class="mono">#${esc(u.account_id)}</span>
                            <span class="badge ${u.role === 'admin' ? 'b-admin' : 'b-role'}">${esc(u.role)}</span>${st}</div>
                    </div>
                    <div class="row-actions">
                        <button class="btn btn-outline btn-icon" onclick="closeProfile()" title="Закрыть"><i data-ico="close"></i></button>
                    </div>
                </div>

                <div class="metrics" style="margin:16px 0">
                    <div class="metric"><div class="metric-label"><i data-ico="radar"></i> Парсингов</div>
                        <div class="metric-value">${u.parses_count}</div>
                        <div class="metric-sub">последний: ${u.last_parse_at ? fmtDate(u.last_parse_at) : '—'}</div></div>
                    <div class="metric"><div class="metric-label"><i data-ico="wifi"></i> Сессий</div>
                        <div class="metric-value">${u.sessions.length}</div><div class="metric-sub">активных сейчас</div></div>
                    <div class="metric"><div class="metric-label"><i data-ico="layers"></i> Профилей</div>
                        <div class="metric-value">${u.profiles.length}</div><div class="metric-sub">трибун настроено</div></div>
                    <div class="metric"><div class="metric-label"><i data-ico="gauge"></i> Лимит / сутки</div>
                        <div class="metric-value">${u.parse_limit || '∞'}</div><div class="metric-sub">0 = без лимита</div></div>
                </div>

                <div class="grid-2" style="gap:16px">
                    <div>
                        <div class="head-row"><h2>${ico('scanFace')} Данные входа</h2></div>
                        <div class="kv">
                            <div class="kv-row"><span class="k">IP</span><span class="v mono">${esc(u.last_ip || '—')}</span></div>
                            <div class="kv-row"><span class="k">Браузер</span><span class="v">${esc(shortUa(u.last_ua))}</span></div>
                            <div class="kv-row"><span class="k">UA</span><span class="v" style="font-size:11.5px;opacity:.7">${esc((u.last_ua || '—').slice(0, 110))}</span></div>
                            <div class="kv-row"><span class="k">Регистрация</span><span class="v">${fmtDate(u.created_at)}</span></div>
                            <div class="kv-row"><span class="k">Вход</span><span class="v">${fmtDate(u.last_login_at)}</span></div>
                            ${u.banned_by ? `<div class="kv-row"><span class="k">Забанил</span><span class="v">${esc(u.banned_by)}</span></div>` : ''}
                        </div>
                    </div>
                    <div>
                        <div class="head-row"><h2>${ico('userCog')} Управление</h2></div>
                        <div class="ucard-actions">
                            <button class="btn ${u.banned ? 'btn-primary' : 'btn-danger'}" onclick="adminToggleBan('${esc(u.username)}', ${u.banned ? 'false' : 'true'})">
                                <i data-ico="${u.banned ? 'shieldCheck' : 'ban'}"></i> ${u.banned ? 'Разбанить' : 'Забанить'}
                            </button>
                            <button class="btn btn-outline" onclick="adminKickSessions('${esc(u.username)}')">
                                <i data-ico="logout"></i> Сбросить сессии
                            </button>
                        </div>
                        <div class="input-group" style="margin-top:12px">
                            <label>Причина бана</label>
                            <input id="admBanReason" class="input-field" placeholder="например: спам токенами" value="${esc(u.ban_reason || '')}">
                        </div>
                        <div class="input-group">
                            <label>Лимит парсингов в сутки (0 — без лимита)</label>
                            <input id="admParseLimit" class="input-field mono" type="number" min="0" max="100000" value="${u.parse_limit || 0}">
                        </div>
                        <div class="input-group">
                            <label>ID аккаунта</label>
                            <input id="admIdInput" class="input-field mono" value="${esc(u.account_id)}" maxlength="24">
                        </div>
                        <div class="input-group">
                            <label>Заметка админа</label>
                            <textarea id="admNotes" class="input-field" rows="2" placeholder="видно только админу">${esc(u.notes || '')}</textarea>
                        </div>
                        <button class="btn btn-primary btn-block" onclick="adminSaveUser('${esc(u.username)}')">
                            <i data-ico="check"></i> Сохранить изменения
                        </button>
                    </div>
                </div>

                <div class="head-row" style="margin-top:20px"><h2>${ico('signal')} Сессии (${u.sessions.length})</h2></div>
                <div class="list-box">
                    ${u.sessions.length ? u.sessions.map(s => `
                        <div class="row-card"><div class="row-main">
                            <div class="row-title mono">${esc(s.ip)}</div>
                            <div class="row-sub">${esc(shortUa(s.ua))} · активность ${fmtDate(s.last_seen)}</div>
                        </div><div class="row-actions"><span class="live-dot"></span></div></div>`).join('')
                    : `<div class="empty"><div class="empty-ico">${ico('monitor')}</div><h4>Нет активных сессий</h4></div>`}
                </div>

                <div class="head-row" style="margin-top:20px"><h2>${ico('layers3')} Профили (${u.profiles.length})</h2></div>
                <div class="list-box">
                    ${u.profiles.length ? u.profiles.map(p => `
                        <div class="row-card"><div class="row-main">
                            <div class="row-title">${esc(p.name)}</div>
                            <div class="row-sub mono">stage ${esc(p.channel_id)} · role ${esc(p.role_id)}</div>
                        </div></div>`).join('')
                    : `<div class="empty"><div class="empty-ico">${ico('layers3')}</div><h4>Профилей нет</h4></div>`}
                </div>
                <p class="muted" style="margin-top:10px">ID может задать только администратор: 3–24 символа, латиница, цифры, _ и -.</p>
            `;
            hydrate(body);
        } catch (err) {
            body.innerHTML = '<div class="empty"><div class="empty-ico">' + ico('alert') + '</div><h4>' + esc(err.message) + '</h4></div>';
            hydrate(body);
        }
    }

    async function adminSaveUser(username) {
        const payload = {};
        const idEl = document.getElementById('admIdInput');
        const limEl = document.getElementById('admParseLimit');
        const noteEl = document.getElementById('admNotes');
        const reasonEl = document.getElementById('admBanReason');
        if (idEl) payload.account_id = idEl.value.trim();
        if (limEl) payload.parse_limit = parseInt(limEl.value || '0', 10) || 0;
        if (noteEl) payload.notes = noteEl.value;
        if (reasonEl) payload.ban_reason = reasonEl.value;
        try {
            const r = await api('/api/admin/users/' + encodeURIComponent(username), {
                method: 'PATCH', body: JSON.stringify(payload)
            });
            toast(r.changes && r.changes.length ? 'Сохранено: ' + r.changes.join(', ') : 'Сохранено');
            await loadAdminUsers();
            await loadState();
            openUserCard(username);
        } catch (err) { toast(err.message, 'err'); }
    }

    async function adminToggleBan(username, banned) {
        const reason = (document.getElementById('admBanReason') || {}).value || '';
        if (banned && !reason.trim()) {
            toast('Укажите причину бана', 'err');
            const el = document.getElementById('admBanReason');
            if (el) { el.focus(); el.classList.add('shake'); setTimeout(() => el.classList.remove('shake'), 500); }
            return;
        }
        try {
            await api('/api/admin/users/' + encodeURIComponent(username), {
                method: 'PATCH', body: JSON.stringify({ banned, ban_reason: reason })
            });
            toast(banned ? 'Пользователь забанен' : 'Пользователь разбанен');
            await loadAdminUsers();
            openUserCard(username);
        } catch (err) { toast(err.message, 'err'); }
    }

    async function adminKickSessions(username) {
        try {
            const r = await api('/api/admin/user/' + encodeURIComponent(username) + '/sessions', { method: 'DELETE' });
            toast('Закрыто сессий: ' + (r.closed || 0));
            openUserCard(username);
        } catch (err) { toast(err.message, 'err'); }
    }

    async function adminSetId(username) {
        const value = document.getElementById('admIdInput').value.trim();
        try {
            await api('/api/admin/users/' + encodeURIComponent(username), {
                method: 'PATCH', body: JSON.stringify({ account_id: value })
            });
            toast('ID обновлён');
            await loadAdminUsers();
            await loadState();
        } catch (err) { toast(err.message, 'err'); }
    }

    /* ---------- админ: статистика ---------- */
    async function loadAdminStats() {
        loadAdminOverview();
        try {
            const st = await api('/api/admin/stats');
            document.getElementById('statUsersCount').textContent = st.registered_users_count;
            document.getElementById('statTokensValid').textContent = `${st.tokens_valid} / ${st.tokens_total}`;
            document.getElementById('statSessionsParses').textContent = `${st.active_sessions_count} / ${st.parses_total}`;

            const rows = [
                ['Зарегистрировано', st.registered_users_count, 'b-role'],
                ['Активных сессий', st.active_sessions_count, 'b-on'],
                ['Рабочих токенов', st.tokens_valid, 'b-on'],
                ['Нерабочих токенов', st.tokens_invalid, st.tokens_invalid ? 'b-off' : 'b-on'],
                ['Профилей у юзеров', st.profiles_count, 'b-role'],
                ['WL / BL', st.whitelist_count + ' / ' + st.blacklist_count, 'b-role'],
                ['Парсингов всего', st.parses_total, 'b-on'],
                ['Заблокировано IP', st.blocked_ips_count, st.blocked_ips_count ? 'b-warn' : 'b-on'],
            ];
            document.getElementById('statsSummaryBox').innerHTML = rows.map(r => `
                <div class="row-card"><span>${r[0]}</span><span class="badge ${r[2]}">${r[1]}</span></div>`).join('');

            const act = (st.activity || []).map(a => `
                <div class="row-card"><div class="row-main">
                    <div class="row-title" style="font-weight:500">${esc(a.text)}</div>
                    <div class="row-sub">${fmtDate(a.at)}</div>
                </div></div>`).join('');
            document.getElementById('statsActivityBox').innerHTML = act || '<div class="empty">Событий пока нет</div>';
        } catch (_) {}
    }


    /* ================= живой мониторинг трибуны ================= */
    let watchId = null, watchTimer = null, watchData = null;

    function watchEls() {
        return {
            sel: document.getElementById('watchProfileSel'),
            int: document.getElementById('watchIntervalSel'),
            btn: document.getElementById('watchToggle'),
            body: document.getElementById('watchBody'),
        };
    }

    async function loadWatchProfiles() {
        const { sel } = watchEls();
        if (!sel) return;
        try {
            const st = await api('/api/stage/stats?hours=24&profile_id=');
            const list = st.available_profiles || [];
            const wanted = list.map(p => p.id + '|' + p.name).join(',');
            if (sel.dataset.filled !== wanted) {
                const keep = sel.value;
                sel.innerHTML = list.length
                    ? list.map(p => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join('')
                    : '<option value="">Нет профилей</option>';
                sel.dataset.filled = wanted;
                if (keep) sel.value = keep;
            }
        } catch (_) { /* нет прав или профилей — оставляем как есть */ }
    }

    async function toggleWatch() {
        const { sel, int, btn } = watchEls();
        if (watchId) { stopWatch(); return; }
        const profileId = sel && sel.value;
        if (!profileId) { toast('Сначала создайте профиль трибуны', 'err'); return; }
        const slot = document.getElementById('selectSlot');
        const accountId = (slot && slot.value) || '';
        btn.classList.add('is-busy');
        btn.disabled = true;
        try {
            const r = await api('/api/watch/start', {
                method: 'POST',
                body: JSON.stringify({
                    profile_id: profileId,
                    account_id: accountId,
                    interval: Number(int && int.value || 8),
                }),
            });
            watchId = r.watch.id;
            watchData = r.watch;
            btn.classList.remove('is-busy');
            btn.disabled = false;
            btn.classList.add('is-on');
            const card = document.getElementById('watchCard');
            if (card) card.classList.add('is-live');
            btn.innerHTML = `<i data-ico="square"></i> Остановить`;
            if (window.PIcons) PIcons(btn);
            toast('Мониторинг запущен', 'ok');
            renderWatch();
            watchTimer = setInterval(pollWatch, 3000);
        } catch (e) {
            btn.classList.remove('is-busy');
            btn.disabled = false;
            toast(e.message || 'Не удалось запустить мониторинг', 'err');
        }
    }

    function stopWatch(silent) {
        if (watchTimer) { clearInterval(watchTimer); watchTimer = null; }
        if (watchId) {
            api(`/api/watch/${watchId}/stop`, { method: 'POST' }).catch(() => {});
        }
        watchId = null;
        const { btn } = watchEls();
        const card = document.getElementById('watchCard');
        if (card) card.classList.remove('is-live');
        if (btn) {
            btn.classList.remove('is-on');
            btn.disabled = false;
            btn.innerHTML = `<i data-ico="play"></i> Следить`;
            if (window.PIcons) PIcons(btn);
        }
        if (!silent) toast('Мониторинг остановлен', 'info');
    }

    async function pollWatch() {
        if (!watchId) return;
        try {
            const r = await api(`/api/watch/${watchId}`);
            watchData = r.watch;
            renderWatch();
            if (!r.watch.running) stopWatch(true);
        } catch (e) {
            stopWatch(true);
        }
    }

    function fmtClock(ts) {
        const d = new Date(ts * 1000);
        return d.toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    }

    function renderWatch() {
        const { body } = watchEls();
        const w = watchData;
        if (!body || !w) return;

        const series = w.series || [];
        const maxN = Math.max(1, ...series.map(p => p.n));
        const pts = series.length > 1
            ? series.map((p, i) => `${(i / (series.length - 1)) * 100},${40 - (p.n / maxN) * 36}`).join(' ')
            : '';
        const spark = pts
            ? `<svg class="watch-spark" viewBox="0 0 100 42" preserveAspectRatio="none">
                 <polyline points="${pts}" fill="none" stroke="currentColor" stroke-width="1.6"
                           stroke-linecap="round" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>
               </svg>`
            : '';

        const events = (w.events || []).slice(0, 14).map(e => `
            <li class="w-ev ${e.kind}">
              <span class="w-ev-ico">${window.PIcon ? PIcon(e.kind === 'join' ? 'arrowDownRight' : 'arrowUpRight', 'ico-sm') : ''}</span>
              <span class="w-ev-name">${esc(e.name || e.uid)}</span>
              <span class="w-ev-kind">${e.kind === 'join' ? 'поднялся' : 'ушёл'}</span>
              <span class="w-ev-time">${fmtClock(e.ts)}</span>
            </li>`).join('') || '<li class="w-ev empty">Пока тихо — никто не заходил и не выходил</li>';

        body.innerHTML = `
          <div class="watch-kpis">
            <div class="w-kpi">
              <span class="w-k">сейчас на трибуне</span>
              <b class="w-v" id="wNow">${w.online}</b>
              <span class="w-sub">пик ${w.peak}</span>
            </div>
            <div class="w-kpi ok">
              <span class="w-k">пришло</span>
              <b class="w-v">+${w.joined_total}</b>
              <span class="w-sub">за ${Math.floor(w.elapsed / 60)} мин</span>
            </div>
            <div class="w-kpi bad">
              <span class="w-k">ушло</span>
              <b class="w-v">−${w.left_total}</b>
              <span class="w-sub">замеров: ${w.ticks}</span>
            </div>
            <div class="w-kpi">
              <span class="w-k">баланс</span>
              <b class="w-v">${w.joined_total - w.left_total >= 0 ? '+' : ''}${w.joined_total - w.left_total}</b>
              <span class="w-sub">${w.running ? 'мониторинг идёт' : 'остановлен'}</span>
            </div>
          </div>
          <div class="watch-grid">
            <div class="w-panel">
              <div class="w-panel-head"><i data-ico="chartArea"></i><span>Поток онлайна</span>
                <em>${w.running ? '<span class="sp-dot live"></span> live' : 'пауза'}</em></div>
              <div class="watch-chart">${spark || '<div class="w-chart-empty">ждём первых замеров…</div>'}</div>
            </div>
            <div class="w-panel">
              <div class="w-panel-head"><i data-ico="sensor"></i><span>Кто пришёл и ушёл</span></div>
              <ul class="w-events">${events}</ul>
            </div>
          </div>
          ${w.last_error ? `<div class="w-err"><i data-ico="alertOctagon"></i> ${esc(w.last_error)}</div>` : ''}
        `;
        if (window.PIcons) PIcons(body);
    }

    /* ================= статистика трибуны ================= */
    let stageRange = 24;
    function setStageRange(h, btn) {
        stageRange = h;
        document.querySelectorAll('#stageRangeSeg button').forEach(b => b.classList.remove('active'));
        if (btn) btn.classList.add('active');
        loadStageStats();
    }

    function fmtNum(n) {
        if (n === null || n === undefined) return '0';
        return Number(n).toLocaleString('ru-RU', { maximumFractionDigits: 2 });
    }

    async function loadStageStats() {
        const sel = document.getElementById('stageProfileSel');
        const profileId = sel.value || '';
        try {
            const st = await api(`/api/stage/stats?hours=${stageRange}&profile_id=${encodeURIComponent(profileId)}`);
            const wanted = (st.available_profiles || []).map(p => p.id + '|' + p.name).join(',');
            if (sel.dataset.filled !== wanted) {
                const opts = ['<option value="">Все трибуны</option>']
                    .concat((st.available_profiles || []).map(p => `<option value="${esc(p.id)}">${esc(p.name)}</option>`));
                sel.innerHTML = opts.join('');
                sel.dataset.filled = wanted;
                sel.value = profileId;
            }

            const live = st.current || (st.series.length ? st.series[st.series.length - 1].avg_total : 0);
            countTo('smNow', live);
            document.getElementById('smNowSub').textContent = st.sessions
                ? `сейчас на трибуне · сессий за период: ${st.sessions}`
                : 'на трибуне сейчас';

            // мини-сводка справа
            document.getElementById('stageMini').innerHTML = [
                ['users', 'Средняя', fmtNum(st.avg_total) + ' чел'],
                ['trophy', 'Пик', fmtNum(st.max_total) + ' чел'],
                ['hourglass3', 'Средняя сессия', st.avg_session_duration_human || '—'],
                ['radarSweep', 'Замеров', fmtNum(st.runs)]
            ].map(([ic, label, val]) => `<div class="mini-row"><i data-ico="${ic}"></i>
                <span>${label}</span><b>${val}</b></div>`).join('');

            // KPI
            const kpi = [
                { ico: 'arrowDownRight', label: 'Пришло', value: '+' + fmtNum(st.joined), tone: 'ok',
                  sub: `${fmtNum(st.avg_joined)} на сессию` },
                { ico: 'arrowUpRight', label: 'Ушло', value: '−' + fmtNum(st.left), tone: 'bad',
                  sub: `${fmtNum(st.avg_left)} на сессию` },
                { ico: 'speed', label: 'Темп прихода', value: fmtNum(st.avg_rate), unit: 'чел/мин', tone: '',
                  sub: `медиана ${fmtNum(st.median_rate)} · макс ${fmtNum(st.max_rate)}` },
                { ico: 'scale', label: 'Баланс', value: (st.net > 0 ? '+' : '') + fmtNum(st.net),
                  tone: st.net > 0 ? 'ok' : st.net < 0 ? 'bad' : '', sub: 'пришло минус ушло' },
                { ico: 'hourglass3', label: 'Сессий', value: fmtNum(st.sessions), tone: '',
                  sub: 'по ' + (stageRange >= 24 ? Math.round(stageRange / 24) + ' дн' : stageRange + ' ч') }
            ];
            document.getElementById('stageKpi').innerHTML = kpi.map((k, i) => `
                <div class="kpi ${k.tone}" style="--i:${i}">
                    <div class="kpi-top"><span class="kpi-ico"><i data-ico="${k.ico}"></i></span><span>${k.label}</span></div>
                    <div class="kpi-value">${k.value}${k.unit ? `<em>${k.unit}</em>` : ''}</div>
                    <div class="kpi-sub">${k.sub}</div>
                </div>`).join('');

            // кольца в герое
            const ringMax = Math.max(1, st.max_total || 1);
            const ringAvg = st.avg_total || 0;
            const ringRate = Math.min(1, (st.avg_rate || 0) / Math.max(0.5, st.max_rate || 1));
            document.getElementById('heroRings').innerHTML = [
                { label: 'наполн.', val: Math.round((live / ringMax) * 100), txt: Math.round((live / ringMax) * 100) + '%' },
                { label: 'средняя', val: Math.round((ringAvg / ringMax) * 100), txt: fmtNum(ringAvg) },
                { label: 'темп', val: Math.round(ringRate * 100), txt: fmtNum(st.avg_rate) }
            ].map((r, i) => {
                const r0 = 34, c = 2 * Math.PI * r0;
                return `<div class="ring" style="--i:${i}">
                    <svg viewBox="0 0 80 80"><circle class="ring-bg" cx="40" cy="40" r="${r0}"></circle>
                    <circle class="ring-fg" cx="40" cy="40" r="${r0}" style="stroke-dasharray:${c};stroke-dashoffset:${c};--target:${c - (c * Math.min(100, r.val)) / 100}"></circle></svg>
                    <div class="ring-txt"><b>${r.txt}</b><span>${r.label}</span></div></div>`;
            }).join('');

            // последний замер
            const last = st.last || null;
            const inBox = document.getElementById('flowIn');
            const outBox = document.getElementById('flowOut');
            const nowTotal = last ? (last.total || 0) : 0;
            const maxAll = Math.max(1, st.max_total || 1);
            const fn = document.getElementById('flowNow');
            if (fn) {
                countTo('flowNow', nowTotal);
                document.getElementById('flowNowBar').style.width = Math.min(100, (nowTotal / maxAll) * 100) + '%';
                document.getElementById('flowNowFoot').textContent =
                    `из пика ${fmtNum(st.max_total)} чел · ${Math.round((nowTotal / maxAll) * 100)}%`;
            }
            document.getElementById('stageFlowSub').textContent = last
                ? `${fmtDate(last.ts)} · на трибуне ${last.total} · +${last.joined} / −${last.left}`
                : 'замеров пока не было';
            if (last) {
                inBox.innerHTML = last.joined
                    ? `<div class="flow-item in">${ico('arrowDownRight')} +${last.joined}<span class="badge-mini">${fmtDate(last.ts)}</span></div>`
                    : '<span class="muted">Никто не пришёл</span>';
                outBox.innerHTML = last.left
                    ? `<div class="flow-item out">${ico('arrowUpRight')} −${last.left}<span class="badge-mini">${fmtDate(last.ts)}</span></div>`
                    : '<span class="muted">Никто не ушёл</span>';
            } else {
                inBox.innerHTML = '<span class="muted">—</span>';
                outBox.innerHTML = '<span class="muted">—</span>';
            }

            drawStageChart(st.series || []);
            drawSpark(st.series || []);
            document.getElementById('stageSparkSub').textContent = st.hottest_hour
                ? `пик прихода в ${st.hottest_hour.label}` : 'средняя по замерам';

            // сессии
            const sess = st.recent_sessions || [];
            document.getElementById('sessionsBadge').textContent = `${sess.length} из ${st.sessions}`;
            document.getElementById('stageSessions').innerHTML = sess.length
                ? sess.map((x, i) => `
                    <div class="session" style="--i:${i}">
                        <div class="session-bar">
                            <div class="session-name">${i === 0 ? '<span class="sp-dot live"></span>' : ''}${esc(x.name || '—')}</div>
                            <div class="session-dur">${x.duration_human}</div>
                        </div>
                        <div class="session-stats">
                            <span class="ss in">${ico('arrowDownRight')} +${x.joined}</span>
                            <span class="ss out">${ico('arrowUpRight')} −${x.left}</span>
                            <span class="ss">${ico('trophy')} пик ${x.peak}</span>
                            <span class="ss">${ico('speed')} ${x.joined_per_minute == null ? '—' : fmtNum(x.joined_per_minute)}/мин</span>
                            <span class="ss">${ico('rotate')} оборот ${x.turnover}</span>
                        </div>
                        <div class="session-when">${fmtDate(x.start)} — ${fmtDate(x.end)}</div>
                    </div>`).join('')
                : `<div class="empty"><div class="empty-ico">${ico('hourglass3')}</div>
                    <h4>Пока нет сессий</h4><p>Запустите парсинг трибуны — сессии появятся сами.</p></div>`;

            // профили
            const maxP = Math.max(1, ...(st.profiles || []).map(p => Math.max(p.joined, p.left)));
            document.getElementById('stageProfiles').innerHTML = (st.profiles && st.profiles.length)
                ? st.profiles.map((p, i) => `
                    <div class="prow" style="--i:${i}">
                        <div class="prow-main"><b>${esc(p.name)}</b>
                            <span class="muted">${p.sessions} сессий · ${p.duration_human}</span></div>
                        <div class="prow-bars">
                            <span class="pb pb-in" style="width:${(p.joined / maxP) * 100}%" title="пришло ${p.joined}"></span>
                            <span class="pb pb-out" style="width:${(p.left / maxP) * 100}%" title="ушло ${p.left}"></span>
                        </div>
                        <div class="prow-nums"><span class="in">+${p.joined}</span><span class="out">−${p.left}</span>
                            <span class="muted">пик ${p.peak} · средняя ${fmtNum(p.avg_total)}</span></div>
                    </div>`).join('')
                : `<div class="empty"><div class="empty-ico">${ico('layers3')}</div><h4>Нет данных</h4></div>`;

            // лента активности периода (из сессий и последнего замера)
            const feed = [];
            if (last) feed.push({ ico: 'radarSweep', text: `Замер: ${last.total} на трибуне, +${last.joined} / −${last.left}`, ts: last.ts, tone: 'p' });
            sess.slice(0, 4).forEach(x => feed.push({ ico: 'hourglass3', text: `Сессия «${x.name}» — ${x.duration_human}, пик ${x.peak}`, ts: x.end, tone: '' }));
            if (st.hottest_hour) feed.push({ ico: 'trophy', text: `Пик прихода в ${st.hottest_hour.label} (+${st.hottest_hour.joined})`, ts: st.hottest_hour.ts, tone: 'warn' });
            document.getElementById('stageActivity').innerHTML = feed.length
                ? feed.map((f, i) => `<div class="act ${f.tone}" style="--i:${i}">
                    <i data-ico="${f.ico}"></i><div><p>${esc(f.text)}</p><span>${fmtDate(f.ts)}</span></div></div>`).join('')
                : '<p class="muted" style="margin:0">Пока тихо.</p>';

            // рекорды
            const recs = [
                ['trophy', 'Пик заполненности', fmtNum(st.max_total) + ' чел'],
                ['hourglass3', 'Самая долгая сессия', st.longest_session ? st.longest_session.duration_human : '—'],
                ['speed', 'Максимальный темп', fmtNum(st.max_rate) + ' /мин'],
                ['arrowDownRight', 'Больше всего пришло', sess.length ? Math.max(...sess.map(x => x.joined)) + ' чел' : '—'],
                ['handRaise', 'Пик поднятых рук', st.last && st.last.hands ? fmtNum(st.last.hands) + ' чел' : '—'],
                ['users', 'Средний онлайн', fmtNum(st.avg_total) + ' чел']
            ];
            document.getElementById('stageRecords').innerHTML = recs.map(([ic, label, val], i) => `
                <div class="rec" style="--i:${i}"><i data-ico="${ic}"></i><span>${label}</span><b>${val}</b></div>`).join('');

            PIcons(document.getElementById('tab-stage'));
            requestAnimationFrame(() => {
                document.querySelectorAll('#heroRings .ring-fg').forEach(c => {
                    c.style.strokeDashoffset = getComputedStyle(c).getPropertyValue('--target');
                });
            });
        } catch (err) {
            toast(err.message, 'err');
        }
    }

    // плавный счётчик для крупных цифр
    function countTo(id, value) {
        const el = document.getElementById(id);
        if (!el) return;
        const from = parseFloat(String(el.textContent).replace(/[^\d.-]/g, '')) || 0;
        const to = Number(value) || 0;
        if (window.matchMedia('(prefers-reduced-motion: reduce)').matches || document.documentElement.dataset.fx === 'lite') {
            el.textContent = fmtNum(to); return;
        }
        const t0 = performance.now(), dur = 700;
        cancelAnimationFrame(el._raf);
        const tick = (t) => {
            const k = Math.min(1, (t - t0) / dur);
            const e = 1 - Math.pow(1 - k, 3);
            el.textContent = fmtNum(Math.round(from + (to - from) * e));
            if (k < 1) el._raf = requestAnimationFrame(tick);
        };
        el._raf = requestAnimationFrame(tick);
    }

    function drawStageChart(series) {
        const chart = document.getElementById('stageChart');
        const xlab = document.getElementById('stageChartX');
        if (!series.length) {
            chart.innerHTML = `<div class="empty" style="width:100%"><div class="empty-ico">${ico('chartArea')}</div>
                <h4>Нет данных</h4><p>Запустите парсинг несколько раз.</p></div>`;
            xlab.innerHTML = '';
            return;
        }
        const maxV = Math.max(1, ...series.map(s => Math.max(s.joined, s.left)));
        const show = series.slice(-24);
        chart.innerHTML = show.map((s, i) => {
            const hIn = (s.joined / maxV) * 100;
            const hOut = (s.left / maxV) * 100;
            return `<div class="bar-wrap" style="--i:${i}">
                <div class="tip"><b>${esc(s.label)}</b><span>+${s.joined} пришло</span>
                    <span>−${s.left} ушло</span><span>на трибуне ${s.avg_total}</span></div>
                <div class="bar joined" style="height:${Math.max(hIn, 1.5)}%"></div>
                <div class="bar left" style="height:${Math.max(hOut, 1.5)}%"></div>
            </div>`;
        }).join('');
        xlab.innerHTML = show.map(s => `<span>${esc(s.label)}</span>`).join('');
    }

    function drawSpark(series) {
        const wrap = document.getElementById('stageSparkWrap');
        if (!series.length) { wrap.innerHTML = `<div class="empty"><h4>Нет данных</h4></div>`; return; }
        const w = 420, h = 130, pad = 6;
        const vals = series.map(s => s.avg_total);
        const max = Math.max(1, ...vals);
        const step = vals.length > 1 ? (w - pad * 2) / (vals.length - 1) : 0;
        const pts = vals.map((v, i) => [pad + i * step, h - pad - (v / max) * (h - pad * 2)]);
        const line = pts.map((p, i) => (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join(' ');
        const area = line + ` L ${pts[pts.length - 1][0].toFixed(1)} ${h} L ${pts[0][0].toFixed(1)} ${h} Z`;
        wrap.innerHTML = `<svg class="spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
            <defs><linearGradient id="sparkGrad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stop-color="rgb(var(--p-rgb))" stop-opacity=".55"/>
                <stop offset="100%" stop-color="rgb(var(--p-rgb))" stop-opacity="0"/>
            </linearGradient></defs>
            <path class="area" d="${area}"></path>
            <path class="line" d="${line}" style="--len:1200"></path>
        </svg>
        <div class="spark-scale"><span>${fmtNum(Math.max(...vals))}</span><span>${fmtNum(Math.min(...vals))}</span></div>`;
    }

    /* ================= история ================= */
    async function loadHistory() {
        const box = document.getElementById('historyList');
        box.innerHTML = '<div class="skeleton" style="height:64px;margin-bottom:10px"></div><div class="skeleton" style="height:64px;margin-bottom:10px"></div><div class="skeleton" style="height:64px"></div>';
        try {
            const r = await api('/api/history?limit=120');
            if (!r.history.length) {
                box.innerHTML = `<div class="empty"><div class="empty-ico">${ico('historyClock')}</div><h4>История пуста</h4><p>Каждый запуск парсинга сохраняется здесь: сколько людей было, сколько пришло и ушло.</p></div>`;
                return;
            }
            const shown = r.history.slice(0, historyLimit);
            box.innerHTML = shown.map((h, i) => {
                const jp = h.joined > 0 ? `<span class="badge-status ok">${ico('trendingUp')} +${h.joined}</span>` : '';
                const lp = h.left > 0 ? `<span class="badge-status banned">${ico('trendingDown')} −${h.left}</span>` : '';
                const rate = (h.joined_per_minute !== null && h.joined_per_minute !== undefined)
                    ? `<span class="badge-status muted">${ico('speed')} ${fmtNum(h.joined_per_minute)}/мин</span>` : '';
                const fill = h.peak ? Math.min(100, Math.round((h.total / h.peak) * 100)) : 0;
                const t = new Date(String(h.ts).replace(' ', 'T'));
                const okT = !isNaN(t.getTime());
                const hm = okT ? String(t.getHours()).padStart(2, '0') + ':' + String(t.getMinutes()).padStart(2, '0') : '—';
                const dd = okT ? String(t.getDate()).padStart(2, '0') + '.' + String(t.getMonth() + 1).padStart(2, '0') : '—';
                return `<div class="hist-row" style="animation:fadeUp .35s var(--spring) both;animation-delay:${Math.min(i * 22, 260)}ms">
                    <div class="hr-time"><b>${hm}</b><span class="hr-date">${dd}</span></div>
                    <div class="hr-main">
                        <div class="hr-top">${esc(h.profile_name || '—')}<span class="hr-total">${h.total}</span></div>
                        <div class="hr-bar"><i style="width:${fill}%"></i></div>
                        <div class="hr-meta">${esc(h.user)} · роль ${h.role} · WL ${h.whitelist} · руки ${h.hands}${h.peak ? ' · пик ' + h.peak : ''}</div>
                    </div>
                    <div class="hr-delta">${jp}${lp}${rate}</div>
                </div>`;
            }).join('') + (r.history.length > historyLimit
                ? `<button class="btn btn-outline btn-block" style="margin-top:12px" onclick="historyLimit += 120; loadHistory()">${ico('plusCircle2')} Показать ещё</button>`
                : '');
            box.classList.toggle('compact', historyCompact);
            hydrate(box);
        } catch (err) { box.innerHTML = '<div class="empty"><h4>' + esc(err.message) + '</h4></div>'; }
    }

    let historyLimit = 40, historyCompact = false;
    function toggleHistoryCompact(btn) {
        historyCompact = !historyCompact;
        document.getElementById('historyList').classList.toggle('compact', historyCompact);
        if (btn) btn.classList.toggle('btn-primary', historyCompact);
    }

    function downloadHistoryCsv() {
        fetch('/api/history.csv', { credentials: 'same-origin' })
            .then(r => r.blob())
            .then(b => {
                const a = document.createElement('a');
                a.href = URL.createObjectURL(b);
                a.download = 'parser-history.csv';
                a.click();
                toast('CSV скачан');
            })
            .catch(() => toast('Не удалось скачать CSV', 'err'));
    }

    /* ---------- парсинг ---------- */
    document.getElementById('selectProfile').addEventListener('change', updatePreview);
    function updatePreview() {
        const p = state.profiles.find(x => x.id === document.getElementById('selectProfile').value);
        const box = document.getElementById('profilePreview');
        if (p) {
            box.style.display = 'grid';
            document.getElementById('prevStage').textContent = p.channel_id;
            document.getElementById('prevRole').textContent = p.role_id;
        } else {
            box.style.display = 'none';
        }
    }

    function popNum(id, val) {
        const el = document.getElementById(id);
        const grid = el.closest('.stats-4');
        if (grid) grid.classList.add('has-data');
        el.textContent = val;
        el.classList.add('pop');
        setTimeout(() => el.classList.remove('pop'), 240);
    }

    async function runParser() {
        const account_id = document.getElementById('selectSlot').value;
        const profile_id = document.getElementById('selectProfile').value;
        if (!account_id || !profile_id) { toast('Выберите слот и профиль', 'err'); return; }
        const btn = document.getElementById('runParseBtn');
        btn.disabled = true;
        btn.classList.add('is-busy');
        btn.innerHTML = ico('loader') + ' Парсинг…';
        setParseStatus('busy', 'Идём на трибуну', 'Подключаемся к Discord и собираем участников…');
        try {
            const res = await api('/api/parse', { method: 'POST', body: JSON.stringify({ account_id, profile_id }) });
            const d = res.result;
            popNum('stTotal', d.total_in_stage);
            popNum('stRole', d.count_role);
            popNum('stWL', d.count_whitelist);
            popNum('stHand', d.count_raised_hand);
            const meta = document.getElementById('metaLine');
            meta.style.display = 'block';
            meta.textContent = `Сервер: ${d.guild_name} · Трибуна: ${d.channel_name}`;
            document.getElementById('parseOut').value = d.formatted_text;
            renderMembers(d);
            countTo('hbCount', d.total_in_stage || 0);
            const oe0 = document.getElementById('outEmpty');
            if (oe0) oe0.style.display = 'none';
            const m = d.metrics || {};
            const parts = [];
            if (m.joined) parts.push(`+${m.joined} пришло`);
            if (m.left) parts.push(`−${m.left} ушло`);
            if (m.joined_per_minute) parts.push(`${m.joined_per_minute}/мин`);
            toast(parts.length ? 'Готово · ' + parts.join(' · ') : 'Готово');
            setParseStatus('ok', 'Парсинг завершён', `${d.total_in_stage} на трибуне · ${d.count_role} с ролью · ${d.count_whitelist} в WL`);
            if (parts.length) {
                const meta2 = document.getElementById('metaLine');
                meta2.textContent += ` · ${parts.join(' · ')}`;
            }
        } catch (err) {
            toast(err.message, 'err');
            setParseStatus('err', 'Парсинг не удался', err.message);
        } finally {
            btn.disabled = false;
            btn.classList.remove('is-busy');
            btn.innerHTML = ico('radarSweep') + ' Запустить парсинг';
            const oe = document.getElementById('outEmpty');
            if (oe) oe.style.display = (document.getElementById('parseOut').value || '').trim() ? 'none' : 'grid';
        }
    }

    function renderMembers(d) {
        const board = document.getElementById('memberBoard');
        if (!board) return;
        const text = d.formatted_text || '';
        const block = (title) => {
            const i = text.indexOf(title);
            if (i < 0) return [];
            const rest = text.slice(i + title.length);
            const stop = rest.search(/\n\n/);
            const body = stop < 0 ? rest : rest.slice(0, stop);
            return body.split('\n').map(x => x.trim()).filter(x => x && !x.startsWith('—'));
        };
        const withRole = block('С ролью');
        const wl = block('White List');
        const hands = block('С поднятой рукой');
        const all = Array.from(new Set([].concat(withRole, wl, hands)));
        if (!all.length) { board.innerHTML = ''; return; }
        const total = Math.max(1, d.total_in_stage || all.length);
        board.innerHTML = `
            <div class="mb-head">
                <div class="mb-title">${ico('userGroup')} Участники <span class="mb-count">${all.length}</span></div>
                <div class="mb-legend">
                    <span class="lgd role">с ролью ${withRole.length}</span>
                    <span class="lgd wl">WL ${wl.length}</span>
                    <span class="lgd hand">рука ${hands.length}</span>
                </div>
            </div>
            <div class="mb-list">${all.slice(0, 120).map((line, i) => {
                const id = (line.match(/\d{15,}/) || [''])[0];
                const name = line.replace(/\(?\d{15,}\)?/, '').replace(/[—–-]\s*$/, '').trim() || ('ID ' + id);
                const tags = [];
                if (withRole.some(x => x.includes(id) || x === line)) tags.push('<span class="mtag role">роль</span>');
                if (wl.some(x => x.includes(id) || x === line)) tags.push('<span class="mtag wl">WL</span>');
                if (hands.some(x => x.includes(id) || x === line)) tags.push('<span class="mtag hand">рука</span>');
                return `<div class="mchip" style="--i:${i}" title="${esc(line)}">
                    <span class="mav">${esc((name[0] || '?').toUpperCase())}</span>
                    <span class="mname">${esc(name.slice(0, 26))}</span>
                    ${tags.join('')}
                </div>`;
            }).join('')}</div>
            <div class="mb-foot">показано ${Math.min(120, all.length)} из ${total} на трибуне</div>`;
        PIcons(board);
    }

    function renderMembers(d) {
        const board = document.getElementById('memberBoard');
        if (!board) return;
        const text = d.formatted_text || '';
        const block = (title) => {
            const i = text.indexOf(title);
            if (i < 0) return [];
            const rest = text.slice(i + title.length);
            const stop = rest.search(/\n\s*\n/);
            const body = stop < 0 ? rest : rest.slice(0, stop);
            return body.split('\n').map(x => x.trim()).filter(x => x && x.charAt(0) !== '—');
        };
        const withRole = block('С ролью');
        const wl = block('White List');
        const hands = block('С поднятой рукой');
        const all = Array.from(new Set([].concat(withRole, wl, hands)));
        if (!all.length) { board.innerHTML = ''; return; }
        const total = Math.max(1, d.total_in_stage || all.length);
        const has = (arr, line, id) => arr.some(x => (id && x.indexOf(id) >= 0) || x === line);
        board.innerHTML =
            '<div class="mb-head"><div class="mb-title">' + ico('userGroup') + ' Участники <span class="mb-count">' + all.length + '</span></div>' +
            '<div class="mb-legend"><span class="lgd role">с ролью ' + withRole.length + '</span>' +
            '<span class="lgd wl">WL ' + wl.length + '</span>' +
            '<span class="lgd hand">рука ' + hands.length + '</span></div></div>' +
            '<div class="mb-list">' + all.slice(0, 120).map((line, i) => {
                const m = line.match(/\d{15,}/);
                const id = m ? m[0] : '';
                let name = line.replace(/\(?\d{15,}\)?/, '').replace(/[—–-]\s*$/, '').trim();
                if (!name) name = 'ID ' + id;
                const tags = [];
                if (has(withRole, line, id)) tags.push('<span class="mtag role">роль</span>');
                if (has(wl, line, id)) tags.push('<span class="mtag wl">WL</span>');
                if (has(hands, line, id)) tags.push('<span class="mtag hand">рука</span>');
                return '<div class="mchip" style="--i:' + i + '" title="' + esc(line) + '">' +
                    '<span class="mav">' + esc((name.charAt(0) || '?').toUpperCase()) + '</span>' +
                    '<span class="mname">' + esc(name.slice(0, 26)) + '</span>' + tags.join('') + '</div>';
            }).join('') + '</div>' +
            '<div class="mb-foot">показано ' + Math.min(120, all.length) + ' из ' + total + ' на трибуне</div>';
        PIcons(board);
    }

    let profView = localStorage.getItem('profView') || 'grid';
    let profQuery = '';

    function setProfView(v) {
        profView = v;
        try { localStorage.setItem('profView', v); } catch (e) {}
        document.querySelectorAll('.vs-btn').forEach(b => b.classList.toggle('is-on', b.dataset.view === v));
        const list = document.getElementById('profilesList');
        if (list) list.className = v === 'grid' ? 'pcard-grid' : 'pcard-grid as-list';
        renderProfiles();
    }

    function filterProfiles() {
        const el = document.getElementById('profSearch');
        profQuery = (el ? el.value : '').trim().toLowerCase();
        renderProfiles();
    }

    function renderProfiles() {
        const box = document.getElementById('profilesList');
        if (!box) return;
        box.className = profView === 'grid' ? 'pcard-grid' : 'pcard-grid as-list';
        document.querySelectorAll('.vs-btn').forEach(b => b.classList.toggle('is-on', b.dataset.view === profView));
        const all = state.profiles || [];
        const list = profQuery
            ? all.filter(p => (p.name || '').toLowerCase().includes(profQuery) ||
                              String(p.channel_id).includes(profQuery) ||
                              String(p.role_id).includes(profQuery))
            : all;
        if (!all.length) {
            box.innerHTML = `<div class="empty-state">${ico('layers3')}<b>Пока ни одного профиля</b><span>Заполните форму слева — трибуна появится здесь</span></div>`;
            return;
        }
        if (!list.length) {
            box.innerHTML = `<div class="empty-state">${ico('searchAlt')}<b>Ничего не нашлось</b><span>Попробуйте другое название или ID</span></div>`;
            return;
        }
        box.innerHTML = list.map((p, i) => `
            <div class="pcard prof" style="--i:${i}">
                <div class="pcard-ico">${ico('broadcast')}</div>
                <div class="pcard-main">
                    <div class="pcard-name">${esc(p.name)}</div>
                </div>
                <div class="pcard-acts">
                    <button class="icon-act" title="Копировать ID" onclick="copyText('${esc(p.channel_id)}')">${ico('copy')}</button>
                    <button class="icon-act danger" title="Удалить" onclick="delProfile('${esc(p.id)}')">${ico('trash')}</button>
                </div>
                <div class="pcard-ids">
                    <span class="pid"><b>stage</b>${esc(p.channel_id)}</span>
                    <span class="pid"><b>role</b>${esc(p.role_id)}</span>
                </div>
            </div>`).join('');
        PIcons(box);
    }

    function setParseStatus(kind, title, sub) {
        const box = document.getElementById('parseStatus');
        if (!box) return;
        box.dataset.kind = kind;
        document.getElementById('psTitle').textContent = title;
        document.getElementById('psSub').textContent = sub || '';
    }

    function toggleRaw() {
        const ta = document.getElementById('parseOut');
        const btn = document.getElementById('rawBtn');
        if (!ta) return;
        const on = ta.classList.toggle('is-open');
        if (btn) btn.classList.toggle('is-on', on);
        if (on) ta.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    }

    function copyOut() {
        const v = document.getElementById('parseOut').value;
        if (!v) return;
        navigator.clipboard.writeText(v).then(() => toast('Скопировано'));
    }
    function copyText(v) {
        if (!v) return;
        navigator.clipboard.writeText(v).then(() => toast('ID скопирован'));
    }
    function saveTxt() {
        const v = document.getElementById('parseOut').value;
        if (!v) return;
        const b = new Blob([v], { type: 'text/plain;charset=utf-8' });
        const a = document.createElement('a');
        a.href = URL.createObjectURL(b);
        a.download = `parser_${Date.now()}.txt`;
        a.click();
    }

    /* ---------- токены ---------- */
    document.getElementById('tokenForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        const label = document.getElementById('tokLabel').value;
        const token = document.getElementById('tokValue').value;
        const btn = document.getElementById('addTokBtn');
        btn.disabled = true;
        try {
            await api('/api/accounts', { method: 'POST', body: JSON.stringify({ label, token }) });
            document.getElementById('tokLabel').value = '';
            document.getElementById('tokValue').value = '';
            toast('Токен добавлен');
            await loadState();
        } catch (err) { toast(err.message, 'err'); }
        finally { btn.disabled = false; }
    });

    async function verifyOne(id) {
        try {
            const r = await api(`/api/accounts/${id}/verify`, { method: 'POST' });
            toast(r.valid ? 'Токен рабочий' : 'Токен нерабочий', r.valid ? 'ok' : 'err');
            await loadState();
        } catch (err) { toast(err.message, 'err'); }
    }
    async function verifyAllTokens() {
        try {
            const r = await api('/api/admin/verify-all', { method: 'POST' });
            toast(`Рабочих: ${r.valid}, нерабочих: ${r.invalid}`);
            await loadState();
        } catch (err) { toast(err.message, 'err'); }
    }
    async function delToken(id) {
        try { await api(`/api/accounts/${id}`, { method: 'DELETE' }); await loadState(); }
        catch (err) { toast(err.message, 'err'); }
    }

    /* ---------- профили и списки ---------- */
    document.getElementById('profileForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        const name = document.getElementById('profName').value;
        const channel_id = document.getElementById('profChannel').value;
        const role_id = document.getElementById('profRole').value;
        try {
            await api('/api/profiles', { method: 'POST', body: JSON.stringify({ name, channel_id, role_id }) });
            document.getElementById('profName').value = '';
            document.getElementById('profChannel').value = '';
            document.getElementById('profRole').value = '';
            toast('Профиль сохранён');
            await loadState();
        } catch (err) { toast(err.message, 'err'); }
    });

    async function delProfile(id) {
        try { await api(`/api/profiles/${id}`, { method: 'DELETE' }); await loadState(); }
        catch (err) { toast(err.message, 'err'); }
    }
    async function addListId(listType) {
        const inp = document.getElementById(listType === 'whitelist' ? 'wlInput' : 'blInput');
        const user_id = inp.value.trim();
        if (!user_id) return;
        try {
            await api('/api/lists', { method: 'POST', body: JSON.stringify({ list_type: listType, user_id }) });
            inp.value = '';
            await loadState();
        } catch (err) { toast(err.message, 'err'); }
    }
    async function delListId(listType, uid) {
        try { await api(`/api/lists/${listType}/${uid}`, { method: 'DELETE' }); await loadState(); }
        catch (err) { toast(err.message, 'err'); }
    }

    /* ---------- смена пароля ---------- */
    document.getElementById('pwForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        const old_password = document.getElementById('oldPw').value;
        const new_password = document.getElementById('newPw').value;
        try {
            await api('/api/me/password', { method: 'POST', body: JSON.stringify({ old_password, new_password }) });
            document.getElementById('oldPw').value = '';
            document.getElementById('newPw').value = '';
            document.getElementById('pwMeter2').dataset.score = 0;
            document.getElementById('pwText2').textContent = 'Надёжность пароля';
            toast('Пароль изменён');
            loadMySessions();
        } catch (err) { toast(err.message, 'err'); }
    });

    document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeProfile(); });
    document.getElementById('profileModal').addEventListener('click', (e) => {
        if (e.target.id === 'profileModal') closeProfile();
    });

    hydrate();
    loadState();
    </script>
</body>
</html>
"""


# ==============================================================================
# СТАТИКА (style.css, theme.js, icons.js)
# ==============================================================================

@app.get("/static/{filename}")
async def static_files(filename: str):
    media = STATIC_FILES.get(filename)
    path = STATIC_DIR / filename
    if not media or not path.exists():
        raise HTTPException(status_code=404, detail="Not found")
    return FileResponse(path, media_type=media, headers={"Cache-Control": "public, max-age=300"})


# ==============================================================================
# ФРОНТЕНД
# ==============================================================================

@app.get("/", response_class=HTMLResponse)
async def index_page():
    return HTMLResponse(content=HTML_TEMPLATE)


if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port, reload=False)
