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
from fastapi.responses import FileResponse, HTMLResponse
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


class AdminUserUpdateRequest(BaseModel):
    account_id: Optional[str] = None
    role: Optional[str] = None
    new_password: Optional[str] = None


# ==============================================================================
# АВТОРИЗАЦИЯ И ПРОВЕРКА ПРАВ
# ==============================================================================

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
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Сессия не найдена — сервер перезапускался или cookie не тот, войдите снова"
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
 
    async with aiohttp.ClientSession() as session:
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
                while time.time() - start_ts < 22:
                    now = time.time()
                    if not sub_sent and (now - start_ts >= 0.8):
                        await send_subscriptions()
 
                    try:
                        raw_msg = await asyncio.wait_for(ws.recv(), timeout=1.0)
                    except asyncio.TimeoutError:
                        await request_missing_members()
                        if sub_sent_at and (now - sub_sent_at >= 6.5):
                            recent_activity = (last_voice_update_at > 0 and (now - last_voice_update_at) < 1.8)
                            all_members_ready = all(
                                (uid in members_map and "roles" in members_map[uid])
                                for uid in voice_states_map
                            )
                            if not recent_activity and (not voice_states_map or all_members_ready or (now - sub_sent_at >= 11.5)):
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
 
                    if sub_sent_at and (time.time() - sub_sent_at >= 6.5):
                        recent_activity = (last_voice_update_at > 0 and (time.time() - last_voice_update_at) < 1.8)
                        all_members_ready = all(
                            (uid in members_map and "roles" in members_map[uid])
                            for uid in voice_states_map
                        )
                        if not recent_activity and (not voice_states_map or all_members_ready or (time.time() - sub_sent_at >= 11.5)):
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

    data = init_storage()
    user = find_user(data, ADMIN_USERNAME)  # админ в файле не хранится
    for u in data.get("users", []):
        if u.get("session_token") and hmac.compare_digest(str(u["session_token"]), session_token):
            user = u
            break
    else:
        if session_token == (data.get("admin_session") or ""):
            _issue_session(response, username=ADMIN_USERNAME, role="admin", ip=ip, ua=ua,
                           secure_cookie=is_https(request))
            return {"status": "ok", "username": ADMIN_USERNAME, "role": "admin"}
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Сессия недействительна")

    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Пользователь не найден")
    _issue_session(response, username=user["username"], role=user.get("role", "user"), ip=ip, ua=ua,
                   secure_cookie=is_https(request))
    return {"status": "ok", "username": user["username"], "role": user.get("role", "user")}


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

    push_audit(data, "admin_edit_user", admin["username"], user["username"], ip)
    save_storage(data)
    return {"status": "ok", "changes": changes}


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
async def api_run_parse(payload: ParseRequest, sess: Dict[str, Any] = Depends(verify_session)):
    data = init_storage()
    account = next((a for a in data["accounts"] if a["id"] == payload.account_id), None)
    if not account:
        raise HTTPException(status_code=404, detail="Выбранный слот не найден.")

    my_profiles = get_user_profiles(data, sess["username"])
    profile = next((p for p in my_profiles if p["id"] == payload.profile_id), None)
    if not profile:
        raise HTTPException(status_code=404, detail="Профиль не найден в вашем списке.")

    try:
        result = await parse_stage_channel(
            token=account["token"],
            stage_channel_id=profile["channel_id"],
            target_role_id=profile["role_id"],
            whitelist=data["whitelist"],
            blacklist=data["blacklist"]
        )
        data["parses_total"] = int(data.get("parses_total", 0)) + 1
        user = find_user(data, sess["username"])
        if user:
            user["parses_count"] = int(user.get("parses_count", 0)) + 1
        push_activity(data, "parse", f"{sess['username']} распарсил «{profile['name']}» "
                                     f"({result.get('total_in_stage', 0)} на трибуне)")
        save_storage(data)
        return {"status": "ok", "result": result}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Ошибка парсинга: {str(e)}")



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
<link rel="stylesheet" href="/static/style.css?v=2">
<script src="/static/icons.js?v=2"></script>
<script src="/static/theme.js?v=2"></script>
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
        <li><i data-ico="fingerprint"></i><span>Свой ID для каждого аккаунта</span></li>
        <li><i data-ico="zap"></i><span>Парсинг трибуны за один клик</span></li>
      </ul>
      <div class="foot">© Parser · доступ только по логину</div>
    </aside>

    <div class="auth-main">
      <div class="auth-switch" role="tablist">
        <button type="button" id="modeLoginBtn" class="auth-mode-btn active" onclick="setAuthMode('login')">
          <i data-ico="login"></i> Вход
        </button>
        <button type="button" id="modeRegisterBtn" class="auth-mode-btn" onclick="setAuthMode('register')">
          <i data-ico="userCheck"></i> Регистрация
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
          <i data-ico="userCheck"></i> Зарегистрироваться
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

  <nav class="nav-tabs">
    <button class="tab-btn active" data-tab="tab-parser" onclick="switchTab('tab-parser', this)">
      <i data-ico="play"></i> Парсинг
    </button>
    <button class="tab-btn" data-tab="tab-profiles" onclick="switchTab('tab-profiles', this)">
      <i data-ico="sliders"></i> Профили <span class="count" id="countProfiles">0</span>
    </button>
    <button class="tab-btn" data-tab="tab-lists" onclick="switchTab('tab-lists', this)">
      <i data-ico="filter"></i> White / Black
    </button>
    <button class="tab-btn" data-tab="tab-me" onclick="switchTab('tab-me', this)">
      <i data-ico="user"></i> Мой профиль
    </button>
    <button id="adminUsersTab" class="tab-btn" data-tab="tab-users" style="display:none" onclick="switchTab('tab-users', this)">
      <i data-ico="users"></i> Пользователи <span class="count" id="countUsers">0</span>
    </button>
    <button id="adminTokensTab" class="tab-btn" data-tab="tab-tokens" style="display:none" onclick="switchTab('tab-tokens', this)">
      <i data-ico="key"></i> Токены <span class="count" id="countTokens">0</span>
    </button>
    <button id="adminStatsTab" class="tab-btn" data-tab="tab-stats" style="display:none" onclick="switchTab('tab-stats', this)">
      <i data-ico="chart"></i> Статистика
    </button>
  </nav>

  <main class="wrap">

    <!-- ---------- Парсинг ---------- -->
    <section id="tab-parser" class="tab-section active">
      <div class="grid-parser">
        <div class="black-card pad">
          <div class="head-row"><h2><i data-ico="zap"></i> Параметры</h2></div>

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
            <i data-ico="radar"></i> Запустить парсинг
          </button>
        </div>

        <div class="black-card pad">
          <div class="head-row">
            <h2><i data-ico="terminal"></i> Результат</h2>
            <div class="row-actions">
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

          <textarea id="parseOut" class="out-area" readonly placeholder="Результат парсинга появится здесь…"></textarea>
        </div>
      </div>
    </section>

    <!-- ---------- Профили ---------- -->
    <section id="tab-profiles" class="tab-section">
      <div class="grid-2">
        <div class="black-card pad">
          <div class="head-row"><h2><i data-ico="folder"></i> Новый профиль</h2></div>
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
          <div class="head-row"><h2><i data-ico="list"></i> Мои профили</h2></div>
          <div id="profilesList" class="list-box"></div>
        </div>
      </div>
    </section>

    <!-- ---------- Списки ---------- -->
    <section id="tab-lists" class="tab-section">
      <div class="grid-2">
        <div class="black-card pad">
          <div class="head-row"><h2><i data-ico="userCheck"></i> White List</h2></div>
          <div class="row-actions" style="gap:8px">
            <input type="text" id="wlInput" class="input-field mono" inputmode="numeric" placeholder="ID пользователя">
            <button onclick="addListId('whitelist')" class="btn btn-emerald"><i data-ico="plus"></i> Добавить</button>
          </div>
          <div id="wlChips" class="chips"></div>
        </div>
        <div class="black-card pad">
          <div class="head-row"><h2><i data-ico="ban"></i> Black List</h2></div>
          <div class="row-actions" style="gap:8px">
            <input type="text" id="blInput" class="input-field mono" inputmode="numeric" placeholder="ID пользователя">
            <button onclick="addListId('blacklist')" class="btn btn-danger"><i data-ico="plus"></i> Добавить</button>
          </div>
          <div id="blChips" class="chips"></div>
        </div>
      </div>
    </section>

    <!-- ---------- Мой профиль ---------- -->
    <section id="tab-me" class="tab-section">
      <div class="grid-2">
        <div class="black-card pad">
          <div class="head-row"><h2><i data-ico="id"></i> Аккаунт</h2></div>
          <div style="display:flex;align-items:center;gap:14px;margin-bottom:18px">
            <span class="avatar xl" id="meAvatar">?</span>
            <div>
              <div style="font-size:17px;font-weight:700" id="meName">—</div>
              <div class="row-sub" id="meId">ID: —</div>
              <div style="margin-top:6px"><span class="badge" id="meRole">user</span></div>
            </div>
          </div>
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
          <div class="head-row"><h2><i data-ico="lock"></i> Смена пароля</h2></div>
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
            <button type="submit" class="btn btn-primary btn-block"><i data-ico="shield"></i> Сменить пароль</button>
          </form>
          <div class="head-row" style="margin-top:22px"><h2><i data-ico="fingerprint"></i> Мои сессии</h2></div>
          <div id="mySessions" class="list-box"></div>
        </div>
      </div>
    </section>

    <!-- ---------- Пользователи (админ) ---------- -->
    <section id="tab-users" class="tab-section">
      <div class="black-card pad">
        <div class="head-row">
          <h2><i data-ico="users"></i> Пользователи</h2>
          <div class="row-actions" style="gap:8px">
            <input type="text" id="userSearch" class="input-field" placeholder="Поиск по логину или ID" oninput="renderUsers()">
            <button onclick="loadAdminUsers()" class="btn btn-outline"><i data-ico="refresh"></i> Обновить</button>
          </div>
        </div>
        <div id="usersList" class="list-box" style="max-height:none"></div>
      </div>
    </section>

    <!-- ---------- Токены (админ) ---------- -->
    <section id="tab-tokens" class="tab-section">
      <div class="grid-2">
        <div class="black-card pad">
          <div class="head-row"><h2><i data-ico="key"></i> Добавить токен</h2></div>
          <form id="tokenForm">
            <div class="input-group">
              <label for="tokLabel">Метка (необязательно)</label>
              <input type="text" id="tokLabel" class="input-field" placeholder="Например: основной аккаунт">
            </div>
            <div class="input-group">
              <label for="tokValue">Токен аккаунта Discord</label>
              <input type="password" id="tokValue" class="input-field mono" placeholder="Токен" required>
            </div>
            <button type="submit" id="addTokBtn" class="btn btn-primary btn-block"><i data-ico="shield"></i> Проверить и добавить</button>
          </form>
        </div>
        <div class="black-card pad">
          <div class="head-row">
            <h2><i data-ico="server"></i> Слоты</h2>
            <button onclick="verifyAllTokens()" class="btn btn-outline"><i data-ico="checkAll"></i> Проверить все</button>
          </div>
          <div id="tokensList" class="list-box"></div>
        </div>
      </div>
    </section>

    <!-- ---------- Статистика (админ) ---------- -->
    <section id="tab-stats" class="tab-section">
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
      <div class="grid-2">
        <div class="black-card pad">
          <div class="head-row"><h2><i data-ico="chart"></i> Сводка</h2></div>
          <div id="statsSummaryBox" class="list-box"></div>
        </div>
        <div class="black-card pad">
          <div class="head-row"><h2><i data-ico="clock"></i> Активность</h2></div>
          <div id="statsActivityBox" class="list-box"></div>
        </div>
      </div>
    </section>

  </main>
</div>

<!-- ================= МОДАЛКА ПРОФИЛЯ ================= -->
<div id="profileModal" style="display:none;position:fixed;inset:0;z-index:9800;background:rgba(4,5,8,.72);backdrop-filter:blur(6px);padding:24px;overflow:auto">
  <div class="black-card" style="max-width:620px;margin:6vh auto;padding:24px;position:relative">
    <button onclick="closeProfile()" class="btn btn-outline btn-icon" style="position:absolute;right:16px;top:16px"><i data-ico="x"></i></button>
    <div id="profileModalBody"></div>
  </div>
</div>

<div id="toastWrap" class="toast-wrap"></div>

    <script>
    /* =========================================================================
       PARSER — клиентская логика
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
        el.innerHTML = ico(type === 'err' ? 'alert' : 'check') + '<span>' + esc(msg) + '</span>';
        w.appendChild(el);
        setTimeout(() => el.remove(), 3600);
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

    function switchTab(tabId, btn) {
        document.querySelectorAll('.tab-section').forEach(s => s.classList.remove('active'));
        document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
        document.getElementById(tabId).classList.add('active');
        btn.classList.add('active');
        if (tabId === 'tab-stats') loadAdminStats();
        if (tabId === 'tab-users') loadAdminUsers();
        if (tabId === 'tab-me') loadMySessions();
    }

    /* ---------- отрисовка ---------- */
    function renderAll() {
        const u = state.current_user || {};
        const isAdmin = u.role === 'admin';

        document.getElementById('myAvatar').textContent = initials(u.username);
        document.getElementById('myName').textContent = u.username || '—';
        document.getElementById('myUid').textContent = u.account_id ? '#' + u.account_id : '';
        const badge = document.getElementById('userBadge');
        badge.textContent = u.role || 'user';
        badge.className = 'badge ' + (isAdmin ? 'b-admin' : 'b-role');

        document.getElementById('adminUsersTab').style.display = isAdmin ? 'inline-flex' : 'none';
        document.getElementById('adminTokensTab').style.display = isAdmin ? 'inline-flex' : 'none';
        document.getElementById('adminStatsTab').style.display = isAdmin ? 'inline-flex' : 'none';

        document.getElementById('countProfiles').textContent = state.profiles.length;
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

        document.getElementById('profilesList').innerHTML = state.profiles.length
            ? state.profiles.map(p => `
                <div class="row-card">
                    <div class="row-main">
                        <div class="row-title">${esc(p.name)}</div>
                        <div class="row-sub">stage ${esc(p.channel_id)} · role ${esc(p.role_id)}</div>
                    </div>
                    <div class="row-actions">
                        <button class="btn btn-danger btn-icon" title="Удалить" onclick="delProfile('${esc(p.id)}')">${ico('trash')}</button>
                    </div>
                </div>`).join('')
            : `<div class="empty">${ico('folder')}Профилей пока нет — создайте первый слева</div>`;

        document.getElementById('wlChips').innerHTML = state.whitelist.length
            ? state.whitelist.map(id => `<div class="chip wl"><span>${esc(id)}</span><button onclick="delListId('whitelist','${esc(id)}')" aria-label="Удалить">${ico('x')}</button></div>`).join('')
            : '<div class="empty">Пусто</div>';
        document.getElementById('blChips').innerHTML = state.blacklist.length
            ? state.blacklist.map(id => `<div class="chip bl"><span>${esc(id)}</span><button onclick="delListId('blacklist','${esc(id)}')" aria-label="Удалить">${ico('x')}</button></div>`).join('')
            : '<div class="empty">Пусто</div>';

        if (isAdmin) {
            document.getElementById('tokensList').innerHTML = state.accounts.length
                ? state.accounts.map(acc => `
                    <div class="row-card">
                        <div class="row-main">
                            <div class="row-title">Слот #${acc.slot_number} · ${esc(acc.label)}
                                <span class="badge ${acc.status === 'valid' ? 'b-on' : 'b-off'}">${acc.status.toUpperCase()}</span>
                            </div>
                            <div class="row-sub">${esc(acc.username)} · ${esc(acc.masked_token)}</div>
                        </div>
                        <div class="row-actions">
                            <button class="btn btn-outline btn-icon" title="Проверить" onclick="verifyOne('${esc(acc.id)}')">${ico('refresh')}</button>
                            <button class="btn btn-danger btn-icon" title="Удалить" onclick="delToken('${esc(acc.id)}')">${ico('trash')}</button>
                        </div>
                    </div>`).join('')
                : `<div class="empty">${ico('key')}Токены не добавлены</div>`;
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
        } catch (_) { box.innerHTML = '<div class="empty">Не удалось загрузить</div>'; }
    }

    /* ---------- админ: пользователи ---------- */
    async function loadAdminUsers() {
        try {
            const r = await api('/api/admin/users');
            adminUsers = r.users;
            document.getElementById('countUsers').textContent = adminUsers.length;
            renderUsers();
        } catch (_) {}
    }

    function renderUsers() {
        const q = (document.getElementById('userSearch').value || '').trim().toLowerCase();
        const list = adminUsers.filter(u =>
            !q || u.username.toLowerCase().includes(q) || String(u.account_id).toLowerCase().includes(q));
        document.getElementById('usersList').innerHTML = list.length
            ? list.map(u => `
                <div class="row-card clickable" onclick="openUserCard('${esc(u.username)}')">
                    <div class="row-main">
                        <div class="row-title">${esc(u.username)}
                            <span class="badge ${u.role === 'admin' ? 'b-admin' : 'b-role'}">${esc(u.role)}</span>
                            <span class="badge">ID ${esc(u.account_id)}</span>
                            ${u.sessions ? `<span class="badge b-on">${u.sessions} сесс.</span>` : ''}
                        </div>
                        <div class="row-sub">IP ${esc(u.last_ip || '—')} · вход ${fmtDate(u.last_login_at)} · парсингов ${u.parses_count}</div>
                    </div>
                    <div class="row-actions">${ico('chevron')}</div>
                </div>`).join('')
            : `<div class="empty">${ico('users')}Пользователей нет</div>`;
    }

    function closeProfile() { document.getElementById('profileModal').style.display = 'none'; }

    async function openUserCard(username) {
        const modal = document.getElementById('profileModal');
        const body = document.getElementById('profileModalBody');
        body.innerHTML = '<div class="muted">Загрузка…</div>';
        modal.style.display = 'block';
        try {
            const u = await api('/api/admin/user/' + encodeURIComponent(username));
            body.innerHTML = `
                <div style="display:flex;align-items:center;gap:14px;margin-bottom:18px">
                    <span class="avatar xl">${esc(initials(u.username))}</span>
                    <div>
                        <div style="font-size:18px;font-weight:700">${esc(u.username)}</div>
                        <div class="row-sub">ID: ${esc(u.account_id)}</div>
                    </div>
                    <span class="badge ${u.role === 'admin' ? 'b-admin' : 'b-role'}" style="margin-left:auto">${esc(u.role)}</span>
                </div>
                <div class="kv">
                    <div class="kv-row"><span class="k">IP</span><span class="v">${esc(u.last_ip || '—')}</span></div>
                    <div class="kv-row"><span class="k">Браузер</span><span class="v">${esc(u.last_ua || '—')}</span></div>
                    <div class="kv-row"><span class="k">Регистрация</span><span class="v">${fmtDate(u.created_at)}</span></div>
                    <div class="kv-row"><span class="k">Последний вход</span><span class="v">${fmtDate(u.last_login_at)}</span></div>
                    <div class="kv-row"><span class="k">Парсингов</span><span class="v">${u.parses_count}</span></div>
                </div>
                <div class="head-row" style="margin-top:18px"><h2>${ico('fingerprint')} Сессии (${u.sessions.length})</h2></div>
                <div class="list-box">
                    ${u.sessions.length ? u.sessions.map(s => `
                        <div class="row-card"><div class="row-main">
                            <div class="row-title">${esc(s.ip)}</div>
                            <div class="row-sub">${esc(shortUa(s.ua))} · ${fmtDate(s.last_seen)}</div>
                        </div></div>`).join('') : '<div class="empty">Нет активных сессий</div>'}
                </div>
                <div class="head-row" style="margin-top:18px"><h2>${ico('sliders')} Профили (${u.profiles.length})</h2></div>
                <div class="list-box">
                    ${u.profiles.length ? u.profiles.map(p => `
                        <div class="row-card"><div class="row-main">
                            <div class="row-title">${esc(p.name)}</div>
                            <div class="row-sub">stage ${esc(p.channel_id)} · role ${esc(p.role_id)}</div>
                        </div></div>`).join('') : '<div class="empty">Профилей нет</div>'}
                </div>
                <div class="head-row" style="margin-top:18px"><h2>${ico('id')} ID аккаунта</h2></div>
                <div class="row-actions" style="gap:8px">
                    <input id="admIdInput" class="input-field mono" value="${esc(u.account_id)}" maxlength="24">
                    <button class="btn btn-primary" onclick="adminSetId('${esc(u.username)}')">Сохранить</button>
                </div>
                <p class="muted" style="margin-top:8px">Свой ID может задать только администратор. 3–24 символа: латиница, цифры, _ и -.</p>
            `;
        } catch (err) {
            body.innerHTML = '<div class="empty">' + esc(err.message) + '</div>';
        }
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
        btn.innerHTML = ico('refresh') + ' Парсинг…';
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
            toast('Готово');
        } catch (err) {
            toast(err.message, 'err');
        } finally {
            btn.disabled = false;
            btn.innerHTML = ico('radar') + ' Запустить парсинг';
        }
    }

    function copyOut() {
        const v = document.getElementById('parseOut').value;
        if (!v) return;
        navigator.clipboard.writeText(v).then(() => toast('Скопировано'));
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
