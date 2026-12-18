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
import math
import re as _re_af
import secrets
import socket
import struct
import time
import unicodedata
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
# v10: v9 Discord закрывает для user-аккаунтов, из-за чего прилетает 4004
DISCORD_GATEWAY_URL = "wss://gateway.discord.gg/?v=10&encoding=json"
# База для проверки токена и профиля аккаунта (антифрод смотрит, чем светится токен)
DISCORD_ME_URL = "https://discord.com/api/v10/users/@me"
# Один и тот же UA в REST и в identify: Discord сверяет их, иначе 4003 Not authenticated
_DISCORD_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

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
    "logo-square.png": "image/png",
    "logo.png": "image/png",
    "motion.css": "text/css",
    "interface.css": "text/css",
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

# ==============================================================================
# АНТИФРОД — НАСТРОЙКИ
# ==============================================================================
# Всё считается на сервере: клиенту не доверяем ни секунды.
AF_ENABLED = os.environ.get("PARSER_ANTIFRAUD", "1") not in ("0", "false", "no")
AF_BLOCK_THRESHOLD = 90      # score, при котором действие режется
AF_HOLD_THRESHOLD = 45       # score, при котором действие уходит на подтверждение
AF_EVENT_TTL = 3600          # сколько живут «горячие» счётчики в памяти
AF_EVENT_LIMIT = 20000       # предохранитель от роста памяти
AF_IP_LIMIT = 3              # сколько аккаунтов с одного IP живут одновременно
AF_MAX_FAILS = 5             # столько неудачных попыток до бана на окно
AF_FAIL_WINDOW = 900         # окно подсчёта неудачных попыток, сек
AF_BAN_STEP = 900            # первый бан 15 минут, дальше ×2
AF_BAN_MAX = 7 * 86400       # потолок бана — неделя
AF_MAX_TOKENS_PER_IP = 12    # сколько разных токенов можно притащить с одного IP за час
AF_ACCOUNT_AGE_DAYS = 3      # аккаунт младше — считаем «молодым» (плюс к score)
AF_MAX_FAILED_TOKENS = 4     # после стольких мёртвых токенов парсинг — только вручную
AF_PARSE_GAP = 1.5           # минимальный зазор между парсингами одного аккаунта, сек
AF_PARSE_HOURLY = 120        # мягкий предел парсингов в час на аккаунт
AF_SLOT_TOUCHES_HOURLY = 25  # сколько раз в час один аккаунт может трогать один слот
AF_SAME_STAGE_USERS = 4      # столько аккаунтов на одну трибуну за час — «ферма»
AF_NONCE_TTL = 120           # сколько живёт nonce на парсинг, сек
AF_DEFAULT_FP_SALT = "af-v1-salt"

# Репутация IP (заполняется локально и из публичных списков)
AF_BAD_IP_RANGES: List[Tuple[int, int, str]] = [
    (0x0A000000, 0x0AFFFFFF, "приватная сеть (RFC1918)"),
    (0x64400000, 0x647FFFFF, "CGNAT (RFC6598)"),
    (0x7F000000, 0x7FFFFFFF, "loopback"),
    (0xAC100000, 0xAC1FFFFF, "приватная сеть (RFC1918)"),
    (0xC0A80000, 0xC0A8FFFF, "приватная сеть (RFC1918)"),
    (0xC6120000, 0xC613FFFF, "документация (TEST-NET-1)"),
    (0xCB007100, 0xCB0071FF, "документация (TEST-NET-3)"),
    (0x64400000, 0x6440FFFF, "CGNAT"),
    (0x64400000, 0x647FFFFF, "CGNAT (RFC6598)"),
]
# Подозрительные ASN/провайдеры-хостеры (по organization из ipinfo/whois-подобных списков)
AF_DATACENTER_HINTS = (
    "digitalocean", "vultr", "linode", "hetzner", "ovh", "contabo", "amazon",
    "aws", "google cloud", "azure", "microsoft", "cloudflare", "scaleway",
    "oracle cloud", "alibaba", "tencent", "selectel", "timeweb", "aeza",
    "beget", "firstbyte", "hostinger", "hostvds", "vdsina", "ihor", "m247",
    "choopa", "leaseweb", "netcup", "gcore", "qrator", "stormwall",
)
# Публичные списки «плохих» сетей (кэшируем на 6 часов)
AF_BLOCKLIST_SOURCES = (
    "https://lists.blocklist.de/lists/all.txt",
    "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt",
)
AF_BLOCKLIST_TTL = 6 * 3600
AF_BLOCKLIST_CACHE: Dict[str, Any] = {"at": 0.0, "ips": set(), "cidrs": []}
# Репутация IP: результат внешних запросов (кэш 24 часа)
AF_IP_REPUTATION: Dict[str, Dict[str, Any]] = {}
AF_REPUTATION_TTL = 24 * 3600

# «Горячие» счётчики в памяти: (bucket, key, value) -> [timestamps]
AF_EVENTS: Dict[Tuple[str, str, str], Deque[float]] = defaultdict(deque)
# Неудачные попытки и баны
AF_FAILS: Dict[str, Deque[float]] = defaultdict(deque)
AF_BANS: Dict[str, Dict[str, Any]] = {}
# Использованные nonce (одноразовые) — защита от повторной отправки запроса
AF_NONCES: Dict[str, float] = {}
# Кэш банов по Discord ID аккаунта (переживает смену нашего пользователя)
AF_DISCORD_BANS: Dict[str, Dict[str, Any]] = {}

# Набор частых «плохих» строк в никах и токенах
AF_BAD_TOKEN_PARTS = (
    "mfa.", "bot ", "bearer ", "token=", "oauth", "discordapp.com/api",
    "%22", "\\", "null", "undefined",
)
AF_BAD_NICK_PARTS = (
    "free nitro", "free-nitro", "freenitro", "nitro free", "steam gift",
    "claim", "airdrop", "giveaway", "промокод", "забери", "подарок", "розыгрыш",
    "casino", "казино", "ставки", "крипт", "crypto", "bitcoin", "usdt",
    "escort", "onlyfans", "продам", "купи", "подпишись", "subscribe",
)
AF_URL_RE = _re_af.compile(r"(https?://|discord\.gg/|t\.me/|www\.)", _re_af.IGNORECASE)
# «Одноразовые» имена для регистрации (не логины реальных людей, а мусор/боты)
AF_DISPOSABLE_RE = _re_af.compile(
    r"(^|[_.\-])(test|tmp|temp|fake|bot|spam|trash|random|qwerty|asdf|user|acc|account|"
    r"drop|mail|temp\d+|throwaway|throw|nobody|anon|guest|hack|brute|farm|farm\d+|"
    r"спам|тест|бот|мусор)([_.\-]|\d|$)",
    _re_af.IGNORECASE,
)
AF_TOKEN_RE = _re_af.compile(r"^[A-Za-z0-9_\-]{24,}\.([A-Za-z0-9_\-]{4,8})\.([A-Za-z0-9_\-]{20,})$")
AF_SNOWFLAKE_RE = _re_af.compile(r"^\d{15,21}$")
AF_UUID_LIKE_RE = _re_af.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", _re_af.IGNORECASE)

# ==============================================================================
# АНТИФРОД — ЯДРО
# ==============================================================================
#
# Схема работы (всё решается на сервере, клиент ничего не может подделать):
#   1. IP и Device-ID определяются по запросу, а не по тому, что прислал браузер.
#   2. Каждое значимое действие пишется в «горячие» счётчики в памяти.
#   3. Перед действием считаем риск (0..100) по десяткам сигналов: мультиаккаунт,
#      ферма трибун, перебор токенов, «мёртвые» токены, разгон по подсказкам,
#      репутация IP, поведение клиента, возраст аккаунта, отпечаток устройства.
#   4. По score: < HOLD — пропускаем, HOLD..BLOCK — требуем подтверждение
#      (анти-бот nonce, сервер выдаёт его сам), >= BLOCK — режем и баним.
#   5. Всё пишется в журнал антифрода, админ видит и правит в /api/admin/antifraud.
#
# Счётчики в памяти намеренно НЕ в Redis: это «горячие» окна на минуты/часы,
# и перезапуск сервера не должен давать форы фроду, но и раздувать хранилище
# тоже не должен. Долгие баны пишутся в data.json (ключ "antifraud").

def _af_norm_ip(ip: str) -> str:
    value = str(ip or "").strip()
    if value.startswith("::ffff:") and "." in value:
        value = value[7:]
    return value or "unknown"


def _af_ip_to_int(ip: str) -> Optional[int]:
    try:
        return struct.unpack("!I", socket.inet_aton(ip))[0]
    except (OSError, ValueError):
        return None


def _af_is_private_ip(ip: str) -> bool:
    ip = _af_norm_ip(ip)
    if ip in ("unknown", ""):
        return True
    if ":" in ip:
        low = ip.lower()
        return low.startswith(("::1", "fc", "fd", "fe80", "::"))
    value = _af_ip_to_int(ip)
    if value is None:
        return True
    for lo, hi, _label in AF_BAD_IP_RANGES:
        if lo <= value <= hi:
            return True
    return False


def _af_client_ip(request: Request) -> str:
    """IP для антифрода: берём X-Forwarded-For, но не доверяем слепо."""
    forwarded = request.headers.get("x-forwarded-for") or ""
    chain = [p.strip() for p in forwarded.split(",") if p.strip()]
    real_ip = (request.headers.get("x-real-ip") or "").strip()
    if real_ip:
        chain.append(real_ip)
    if request.client and request.client.host:
        chain.append(request.client.host)
    for candidate in chain:
        if not _af_is_private_ip(candidate):
            return _af_norm_ip(candidate)
    return _af_norm_ip(chain[-1] if chain else "unknown")


def _af_now() -> float:
    return time.time()


def _af_prune() -> None:
    """Подчищает горячие счётчики, чтобы память не текла."""
    now = _af_now()
    if len(AF_EVENTS) > AF_EVENT_LIMIT:
        for key in list(AF_EVENTS.keys())[: len(AF_EVENTS) - AF_EVENT_LIMIT]:
            AF_EVENTS.pop(key, None)
    for key, dq in list(AF_EVENTS.items()):
        while dq and now - dq[0] > AF_EVENT_TTL:
            dq.popleft()
        if not dq:
            AF_EVENTS.pop(key, None)
    for key in list(AF_NONCES.keys()):
        if now - AF_NONCES[key] > AF_NONCE_TTL:
            AF_NONCES.pop(key, None)
    for ip in list(AF_BANS.keys()):
        if float(AF_BANS[ip].get("until", 0)) < now - 86400:
            AF_BANS.pop(ip, None)


def _af_hit(bucket: str, key: str, value: str = "") -> int:
    """Записать событие и вернуть, сколько таких было за окно."""
    now = _af_now()
    dq = AF_EVENTS[(bucket, str(key), str(value))]
    dq.append(now)
    while dq and now - dq[0] > AF_EVENT_TTL:
        dq.popleft()
    return len(dq)


def _af_count(bucket: str, key: str, window: float, value: Optional[str] = None) -> int:
    now = _af_now()
    total = 0
    if value is not None:
        dq = AF_EVENTS.get((bucket, str(key), str(value)))
        if not dq:
            return 0
        for ts in dq:
            if now - ts <= window:
                total += 1
        return total
    for (b, k, _v), dq in AF_EVENTS.items():
        if b != bucket or k != str(key):
            continue
        for ts in dq:
            if now - ts <= window:
                total += 1
    return total


def _af_distinct(bucket: str, key: str, window: float) -> Dict[str, int]:
    """{value: сколько раз за окно} — например, сколько разных токенов с одного IP."""
    now = _af_now()
    out: Dict[str, int] = {}
    for (b, k, v), dq in AF_EVENTS.items():
        if b != bucket or k != str(key):
            continue
        n = sum(1 for ts in dq if now - ts <= window)
        if n:
            out[v] = n
    return out


def _af_ascii(text: str) -> str:
    """HTTP-заголовки: только ASCII, без переводов строк и пустых значений."""
    clean = str(text or "").encode("ascii", "ignore").decode("ascii")
    clean = "".join(ch for ch in clean if ch >= " " and ch != "\x7f").strip()
    return clean or "risk"


def _af_nonce_issue(kind: str, subject: str) -> str:
    """Серверный одноразовый nonce. Клиент его только возвращает."""
    nonce = secrets.token_hex(16)
    AF_NONCES[nonce] = _af_now() + AF_NONCE_TTL
    return nonce


def _af_nonce_check(nonce: str, kind: str, subject: str) -> bool:
    """Проверка nonce: одноразовый, живой, выданный именно этому субъекту."""
    token = str(nonce or "").strip()
    if not token:
        return False
    exp = AF_NONCES.get(token)
    if not exp:
        return False
    if exp < _af_now():
        AF_NONCES.pop(token, None)
        return False
    AF_NONCES.pop(token, None)  # одноразовый
    return True


def _af_device_fp(request: Request) -> str:
    """Отпечаток устройства с сервера: UA + язык + набор заголовков."""
    raw = "|".join([
        request.headers.get("user-agent", "")[:300],
        request.headers.get("accept-language", "")[:80],
        request.headers.get("sec-ch-ua", "")[:160],
        request.headers.get("sec-ch-ua-platform", "")[:40],
        request.headers.get("accept", "")[:120],
    ])
    return hashlib.sha256((AF_DEFAULT_FP_SALT + raw).encode("utf-8")).hexdigest()[:32]


def _af_client_signal(request: Request) -> Dict[str, Any]:
    """Признаки «не-браузера»: боты, curl, python-requests, заголовочные подделки."""
    ua = (request.headers.get("user-agent") or "")
    low = ua.lower()
    signals: Dict[str, Any] = {"ua": ua[:180], "empty_ua": not ua}
    if not ua:
        signals["ua_missing"] = True
    if any(x in low for x in ("curl", "wget", "python-requests", "aiohttp", "okhttp",
                              "go-http-client", "httpclient", "postman", "insomnia",
                              "node-fetch", "axios", "java/", "libwww", "scrapy")):
        signals["ua_tool"] = True
    if "headless" in low or "phantom" in low or "puppeteer" in low or "playwright" in low:
        signals["ua_headless"] = True
    if not request.headers.get("accept-language"):
        signals["no_lang"] = True
    if not request.headers.get("accept"):
        signals["no_accept"] = True
    if (request.headers.get("sec-fetch-mode") or "") == "":
        signals["no_sec_fetch"] = True
    if "discord" in low:
        signals["ua_discord"] = True
    return signals


def _af_ip_reputation(ip: str) -> Dict[str, Any]:
    """Локальная + внешняя репутация IP. Внешние запросы — с кэшем на сутки."""
    ip = _af_norm_ip(ip)
    if _af_is_private_ip(ip):
        return {"private": True, "score": 0, "reasons": []}
    cached = AF_IP_REPUTATION.get(ip)
    now = _af_now()
    if cached and now - float(cached.get("at", 0)) < AF_REPUTATION_TTL:
        return cached
    rep: Dict[str, Any] = {"private": False, "score": 0, "reasons": [], "at": now}
    try:
        req = urllib.request.Request(
            f"https://ipinfo.io/{ip}/json",
            headers={"User-Agent": "parser-antifraud/1.0"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=3) as resp:
            payload = json.loads(resp.read().decode("utf-8") or "{}")
        org = str(payload.get("org") or "").lower()
        rep["org"] = str(payload.get("org") or "")
        rep["country"] = str(payload.get("country") or "")
        if any(h in org for h in AF_DATACENTER_HINTS):
            rep["score"] += 25
            rep["reasons"].append(f"IP хостера/датацентра ({payload.get('org')})")
        if payload.get("bogon"):
            rep["score"] += 20
            rep["reasons"].append("IP помечен как bogon")
    except Exception:
        pass
    AF_IP_REPUTATION[ip] = rep
    return rep


def _af_blocklist_refresh(force: bool = False) -> None:
    """Подтягивает публичные списки плохих сетей. Тихо падает, если нет сети."""
    now = _af_now()
    if not force and now - float(AF_BLOCKLIST_CACHE.get("at", 0)) < AF_BLOCKLIST_TTL:
        return
    ips: set = set()
    cidrs: List[Tuple[int, int]] = []
    for url in AF_BLOCKLIST_SOURCES:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "parser-antifraud/1.0"})
            with urllib.request.urlopen(req, timeout=5) as resp:
                text = resp.read().decode("utf-8", "ignore")
        except Exception:
            continue
        for line in text.splitlines()[:200000]:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "/" in line:
                try:
                    net = line.split("/")
                    base = _af_ip_to_int(net[0])
                    if base is None:
                        continue
                    bits = int(net[1])
                    mask = (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF
                    cidrs.append((base & mask, (base & mask) | (~mask & 0xFFFFFFFF)))
                except Exception:
                    continue
            elif AF_SNOWFLAKE_RE.match(line) is None:
                ips.add(_af_norm_ip(line))
    AF_BLOCKLIST_CACHE["at"] = now
    AF_BLOCKLIST_CACHE["ips"] = ips
    AF_BLOCKLIST_CACHE["cidrs"] = cidrs


def _af_ip_in_blocklist(ip: str) -> bool:
    _af_blocklist_refresh()
    ip = _af_norm_ip(ip)
    if ip in AF_BLOCKLIST_CACHE.get("ips", set()):
        return True
    value = _af_ip_to_int(ip)
    if value is None:
        return False
    for lo, hi in AF_BLOCKLIST_CACHE.get("cidrs", []):
        if lo <= value <= hi:
            return True
    return False


def _af_ban_state(ip: str) -> Optional[Dict[str, Any]]:
    ip = _af_norm_ip(ip)
    entry = AF_BANS.get(ip)
    now = _af_now()
    if not entry:
        return None
    if float(entry.get("until", 0)) <= now:
        return None
    return entry


def _af_ban(ip: str, reason: str, score: int, hours: Optional[float] = None) -> Dict[str, Any]:
    ip = _af_norm_ip(ip)
    prev = AF_BANS.get(ip, {})
    strikes = int(prev.get("strikes", 0)) + 1
    duration = hours * 3600 if hours else min(AF_BAN_STEP * (2 ** (strikes - 1)), AF_BAN_MAX)
    until = _af_now() + duration
    entry = {
        "ip": ip,
        "reason": str(reason)[:200],
        "score": int(score),
        "strikes": strikes,
        "at": _af_now(),
        "until": until,
        "duration": duration,
    }
    AF_BANS[ip] = entry
    # долгие баны (>10 мин) сохраняем, чтобы перезапуск сервера их не снимал
    if duration >= 600:
        try:
            _af_persist_ban(entry)
        except Exception:
            pass
    return entry


def _af_persist_ban(entry: Dict[str, Any]) -> None:
    """Пишет бан в data.json, не перетирая остальное состояние."""
    raw: Dict[str, Any] = {}
    if DATA_FILE.exists():
        try:
            with open(DATA_FILE, "r", encoding="utf-8") as f:
                raw = json.load(f) or {}
        except Exception:
            raw = {}
    af = raw.setdefault("antifraud", {})
    bans = af.setdefault("bans", {})
    bans[_af_norm_ip(entry.get("ip", ""))] = entry
    if len(bans) > 300:
        for key in sorted(bans, key=lambda k: float(bans[k].get("until", 0)))[: len(bans) - 300]:
            bans.pop(key, None)
    try:
        temp_file = DATA_FILE.parent / f"data_{secrets.token_hex(6)}.json.tmp"
        with open(temp_file, "w", encoding="utf-8") as f:
            json.dump(raw, f, ensure_ascii=False, indent=2)
        os.replace(temp_file, DATA_FILE)
    except Exception:
        pass


def _af_unban(ip: str) -> bool:
    ip = _af_norm_ip(ip)
    # счётчики неудач пишутся с префиксом ("auth:1.2.3.4"), снимаем и их
    existed = AF_BANS.pop(ip, None) is not None
    for key in [k for k in AF_BANS if k.split(":", 1)[-1] == ip]:
        AF_BANS.pop(key, None)
        existed = True
    for key in [k for k in AF_FAILS if k.split(":", 1)[-1] == ip]:
        AF_FAILS.pop(key, None)
    AUTH_ATTEMPTS.pop(ip, None)
    BLOCKED_IPS.pop(ip, None)
    try:
        if DATA_FILE.exists():
            with open(DATA_FILE, "r", encoding="utf-8") as f:
                raw = json.load(f) or {}
            bans = raw.get("antifraud", {}).get("bans") or {}
            removed = bans.pop(ip, None) is not None
            for key in [k for k in bans if k.split(":", 1)[-1] == ip]:
                bans.pop(key, None)
                removed = True
            if removed:
                existed = True
                temp_file = DATA_FILE.parent / f"data_{secrets.token_hex(6)}.json.tmp"
                with open(temp_file, "w", encoding="utf-8") as f:
                    json.dump(raw, f, ensure_ascii=False, indent=2)
                os.replace(temp_file, DATA_FILE)
    except Exception:
        pass
    return existed


def _af_record_fail(key: str, kind: str = "fail") -> Dict[str, Any]:
    """Неудачная попытка. По достижении лимита — бан."""
    now = _af_now()
    dq = AF_FAILS[str(key)]
    dq.append(now)
    while dq and now - dq[0] > AF_FAIL_WINDOW:
        dq.popleft()
    result = {"fails": len(dq), "banned": False}
    if len(dq) >= AF_MAX_FAILS:
        entry = _af_ban(str(key), f"перебор: {kind} ({len(dq)} попыток за {AF_FAIL_WINDOW // 60} мин)", 95)
        result["banned"] = True
        result["until"] = entry["until"]
        dq.clear()
    return result


def _af_is_banned(ip: str) -> bool:
    return _af_ban_state(ip) is not None


def _af_ban_response(entry: Dict[str, Any]) -> HTTPException:
    remain = max(1, int(float(entry.get("until", 0)) - _af_now()))
    mins = max(1, math.ceil(remain / 60))
    return HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail=f"Доступ временно заблокирован антифродом ({mins} мин). Причина: {entry.get('reason', 'подозрительная активность')}",
        # Retry-After — только цифры, никакого текста
        headers={"Retry-After": str(int(remain))},
    )


def _af_hold_response(score: int, reasons: List[str], kind: str, subject: str) -> HTTPException:
    """Требуем подтверждение: сервер сам выдаёт nonce, клиент его возвращает."""
    nonce = _af_nonce_issue(kind, subject)
    return HTTPException(
        status_code=status.HTTP_428_PRECONDITION_REQUIRED,
        detail="Требуется подтверждение антифрода: повторите запрос с подтверждением.",
        headers={
            "X-AF-Confirm": "1",
            "X-AF-Nonce": nonce,
            "X-AF-Score": str(score),
            # заголовки только latin-1: русский текст кириллицей ломает ответ
            "X-AF-Reason": _af_ascii("; ".join(r for r in reasons[:4] if r.strip()))[:300],
        },
    )


def _af_log(data: Optional[Dict[str, Any]], kind: str, ip: str, score: int,
           reasons: List[str], user: str = "", action: str = "") -> None:
    """Журнал антифрода в data.json (последние 500 событий)."""
    if not isinstance(data, dict):
        return
    log = data.setdefault("antifraud", {}).setdefault("log", [])
    log.append({
        "at": int(_af_now()),
        "kind": kind,
        "ip": _af_norm_ip(ip),
        "score": int(score),
        "reasons": reasons[:6],
        "user": user,
        "action": action,
    })
    if len(log) > 500:
        del log[: len(log) - 500]


def _af_salt(data: Dict[str, Any]) -> str:
    """Персональная соль для необратимого хэширования IP/отпечатков в хранилище."""
    af = data.setdefault("antifraud", {})
    if not af.get("salt"):
        af["salt"] = secrets.token_hex(24)
    return str(af["salt"])


def _af_hash(data: Dict[str, Any], value: str) -> str:
    return hashlib.sha256((_af_salt(data) + "|" + str(value)).encode("utf-8")).hexdigest()[:40]


def _af_ip_markers(data: Dict[str, Any], ip: str) -> List[str]:
    """Маркеры IP: /24 для IPv4 (как в антифроде почты), /64 для IPv6."""
    ip = _af_norm_ip(ip)
    markers: List[str] = []
    if ":" in ip:
        parts = [p for p in ip.split(":") if p != ""]
        markers.append("v6:" + ":".join(parts[:4]))
        return markers
    parts = ip.split(".")
    if len(parts) == 4:
        markers.append("v4:" + ".".join(parts[:3]) + ".0/24")
        markers.append("v4full:" + ip)
    return markers


def _af_user_risk(data: Dict[str, Any], username: str, ip: str,
                  fp: str, client: Dict[str, Any]) -> Tuple[int, List[str]]:
    """Риск по уже известному пользователю (до выполнения действия)."""
    score = 0
    reasons: List[str] = []
    user = find_user(data, username)
    af = data.setdefault("antifraud", {})
    trusted = bool((user or {}).get("af_trusted")) or username == ADMIN_USERNAME
    if trusted:
        return 0, []
    if not user:
        return 0, []
    now = _af_now()

    # возраст аккаунта
    created = int(user.get("created_at", 0) or 0)
    age_days = (now - created) / 86400 if created else 0
    if created and age_days < AF_ACCOUNT_AGE_DAYS:
        score += 12
        reasons.append(f"молодой аккаунт ({age_days:.1f} дн.)")
    if created and (now - created) < 1800:
        score += 10
        reasons.append("аккаунт создан только что")

    # отпечаток устройства
    afu = user.setdefault("af_devices", {})
    fp_h = _af_hash(data, fp)
    if fp_h not in afu:
        if afu:
            score += 14
            reasons.append("новое устройство для аккаунта")
        afu[fp_h] = int(now)
        if len(afu) > 30:
            for k in sorted(afu, key=lambda k: afu[k])[: len(afu) - 30]:
                afu.pop(k, None)

    # IP-сеть аккаунта
    user_ips = user.setdefault("af_ips", {})
    markers = _af_ip_markers(data, ip)
    known = any(_af_hash(data, m) in user_ips for m in markers)
    if not known:
        if user_ips:
            score += 10
            reasons.append("вход с новой сети")
        for m in markers:
            user_ips[_af_hash(data, m)] = int(now)
        if len(user_ips) > 40:
            for k in sorted(user_ips, key=lambda k: user_ips[k])[: len(user_ips) - 40]:
                user_ips.pop(k, None)

    # клиентские признаки
    if client.get("ua_tool"):
        score += 25
        reasons.append("клиент похож на скрипт (curl/python/okhttp)")
    if client.get("ua_headless"):
        score += 20
        reasons.append("headless-браузер")
    if client.get("ua_missing"):
        score += 15
        reasons.append("пустой User-Agent")
    if client.get("no_lang") or client.get("no_accept"):
        score += 6
        reasons.append("неполные заголовки браузера")

    # поведение: сколько разных аккаунтов на этом IP
    accounts_on_ip = _af_distinct("login_ip", _af_hash(data, _af_ip_markers(data, ip)[0] if _af_ip_markers(data, ip) else ip), 86400)
    if len(accounts_on_ip) > AF_IP_LIMIT:
        score += 18
        reasons.append(f"с IP за сутки входили {len(accounts_on_ip)} аккаунтов")

    # много трибун за короткое время
    stages = _af_count("stage", username, 3600)
    if stages > 6:
        score += 14
        reasons.append(f"{stages} обращений к трибунам за час")
    if _af_count("parse", username, 3600) > AF_PARSE_HOURLY:
        score += 20
        reasons.append("слишком много парсингов за час")

    # уже были наказания
    strikes = int((user.get("af_strikes") or 0))
    if strikes:
        score += min(30, strikes * 10)
        reasons.append(f"прошлых нарушений: {strikes}")

    return min(score, 100), reasons


def _af_parse_risk(data: Dict[str, Any], username: str, ip: str, account: Dict[str, Any],
                   profile: Dict[str, Any]) -> Tuple[int, List[str]]:
    """Риск конкретно перед парсингом (ферма, перебор, здоровье слота)."""
    score = 0
    reasons: List[str] = []
    now = _af_now()

    if account.get("status") == "invalid":
        score += 30
        reasons.append("токен слота уже помечен недействительным")
    if int(account.get("af_fail_streak", 0) or 0) >= 3:
        score += 25
        reasons.append("слот подряд отваливался")

    slot = account.get("id", "")
    touches = _af_count("slot_touch", username, 3600, slot)
    if touches > AF_SLOT_TOUCHES_HOURLY:
        score += 20
        reasons.append(f"один слот за час трогали {touches} раз")

    last = float((data.get("antifraud", {}).get("last_parse", {}) or {}).get(username, 0) or 0)
    if last and now - last < AF_PARSE_GAP:
        score += 15
        reasons.append("парсинги идут чаще, чем раз в 1.5 с")

    # ферма: несколько наших аккаунтов на одну и ту же трибуну за час
    stage_users = _af_distinct("stage", profile.get("id", ""), 3600)
    if len(stage_users) > AF_SAME_STAGE_USERS:
        score += 22
        reasons.append(f"на одну трибуну за час заходили {len(stage_users)} аккаунтов")

    return min(score, 100), reasons


def _af_token_risk(data: Dict[str, Any], username: str, ip: str, token: str) -> Tuple[int, List[str]]:
    """Риск добавления токена: чужой токен, перебор, массовый скрейп."""
    score = 0
    reasons: List[str] = []
    clean = _clean_discord_token(token)
    if len(clean) < 50:
        score += 15
        reasons.append("токен подозрительно короткий")
    if not AF_TOKEN_RE.match(clean):
        score += 10
        reasons.append("токен не похож на формат Discord")
    low = clean.lower()
    if any(part in low for part in AF_BAD_TOKEN_PARTS):
        score += 25
        reasons.append("в токене мусор/подделка")

    ip_hash = _af_hash(data, _af_norm_ip(ip))
    tokens_from_ip = _af_distinct("token_ip", ip_hash, 3600)
    if len(tokens_from_ip) >= AF_MAX_TOKENS_PER_IP:
        score += 30
        reasons.append(f"с этого IP за час залито {len(tokens_from_ip)} разных токенов")
    fails = _af_count("token_fail", username, 86400)
    if fails >= AF_MAX_FAILED_TOKENS:
        score += 30
        reasons.append(f"мёртвых токенов за сутки: {fails}")
    return min(score, 100), reasons


def _af_discord_account_age_days(token: str) -> Optional[float]:
    """Возраст Discord-аккаунта из snowflake в первой части токена."""
    import base64 as _b64
    try:
        part = str(token or "").split(".")[0]
        if not part:
            return None
        part += "=" * (-len(part) % 4)
        discord_id = int(_b64.urlsafe_b64decode(part))
        created_ms = (discord_id >> 22) + 1420070400000
        return (time.time() * 1000 - created_ms) / 86400000
    except Exception:
        return None


def _af_scan_members(members: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Антифрод по содержимому трибуны: ники-приманки, боты, дубли."""
    now = _af_now()
    flagged: List[Dict[str, Any]] = []
    seen_names: Dict[str, int] = defaultdict(int)
    bots = 0
    for m in members or []:
        if not isinstance(m, dict):
            continue
        uid = str(m.get("id") or m.get("user_id") or "")
        name = str(m.get("name") or "")
        low = name.lower()
        flags: List[str] = []
        if m.get("bot"):
            bots += 1
            flags.append("бот-аккаунт")
        if any(part in low for part in AF_BAD_NICK_PARTS):
            flags.append("ник-приманка (скам/крипта/розыгрыш)")
        if AF_URL_RE.search(name):
            flags.append("ссылка в нике")
        if not name.strip():
            flags.append("пустой ник")
        norm = "".join(ch for ch in unicodedata.normalize("NFKC", low) if ch.isalnum())
        if norm:
            seen_names[norm] += 1
        if flags:
            flagged.append({"id": uid, "name": name[:80], "flags": flags})
    dupes = [n for n, c in seen_names.items() if c > 1]
    return {
        "flagged": flagged[:50],
        "flagged_count": len(flagged),
        "bots": bots,
        "duplicate_names": len(dupes),
        "checked_at": int(now),
    }


def _af_check_request(request: Request, kind: str, data: Optional[Dict[str, Any]] = None,
                      username: str = "", extra_score: int = 0,
                      extra_reasons: Optional[List[str]] = None,
                      subject: str = "") -> Dict[str, Any]:
    """
    Главная точка проверки. Возвращает вердикт:
      {"allow": bool, "score": int, "reasons": [...], "ip": str, "fp": str}
    Бросает HTTPException при бане или требовании подтверждения.
    """
    ip = _af_client_ip(request)
    fp = _af_device_fp(request)
    client = _af_client_signal(request)
    if not AF_ENABLED:
        return {"allow": True, "score": 0, "reasons": [], "ip": ip, "fp": fp}

    _af_prune()

    banned = _af_ban_state(ip)
    if banned:
        _af_log(data, "block", ip, 100, ["IP в бане: " + str(banned.get("reason", ""))], username, kind)
        raise _af_ban_response(banned)

    score = 0
    reasons: List[str] = []

    if _af_ip_in_blocklist(ip):
        score += 60
        reasons.append("IP есть в публичных списках плохих сетей")

    rep = _af_ip_reputation(ip)
    if rep.get("score"):
        score += int(rep["score"])
        reasons.extend(rep.get("reasons") or [])

    if data is not None and username:
        us, ur = _af_user_risk(data, username, ip, fp, client)
        score += us
        reasons.extend(ur)
    if client.get("ua_tool") or client.get("ua_headless"):
        score += 30
        reasons.append("запрос без браузера")
    # железные признаки скрипта: нет Accept/Accept-Language, не браузерный UA
    if client.get("no_lang") and client.get("no_accept"):
        score += 20
        reasons.append("нет браузерных заголовков (Accept/Accept-Language)")

    score += int(extra_score)
    if extra_reasons:
        reasons.extend(extra_reasons)

    score = max(0, min(100, score))

    if score >= AF_BLOCK_THRESHOLD:
        if data is not None and username:
            user = find_user(data, username)
            if user and not user.get("af_trusted"):
                user["af_strikes"] = int(user.get("af_strikes", 0) or 0) + 1
        entry = _af_ban(ip, "; ".join(reasons[:3]) or "высокий риск", score, hours=1)
        _af_log(data, "ban", ip, score, reasons, username, kind)
        if data is not None:
            push_audit(data, "antifraud_ban", username or "?", ip, ip)
            try:
                save_storage(data)
            except Exception:
                pass
        raise _af_ban_response(entry)

    if score >= AF_HOLD_THRESHOLD:
        _af_log(data, "hold", ip, score, reasons, username, kind)
        raise _af_hold_response(score, reasons, kind, subject or username or ip)

    if score > 0:
        _af_log(data, "watch", ip, score, reasons, username, kind)
    return {"allow": True, "score": score, "reasons": reasons, "ip": ip, "fp": fp}


def _af_note_success(data: Dict[str, Any], username: str, kind: str = "") -> None:
    """Сброс «штрафных» счётчиков после нормального действия."""
    user = find_user(data, username) if isinstance(data, dict) else None
    if user:
        user["af_last_ok_at"] = int(_af_now())
    AF_FAILS.pop(str(username), None)


def _af_gate(request: Request) -> None:
    """
    Быстрый шлагбаум до всей логики: бан, грубые боты, флуд запросами.
    Ничего не читает из хранилища — только память и кэши.
    """
    ip = _af_client_ip(request)
    banned = _af_ban_state(ip)
    if banned:
        raise _af_ban_response(banned)

    client = _af_client_signal(request)
    path = request.url.path
    # браузер всегда присылает Accept; curl/python его не пришлют
    if client.get("ua_tool") and not request.headers.get("accept"):
        if _af_hit("bot_probe", ip, path) >= 3:
            _af_ban(ip, "скриптовые запросы к API без браузерных заголовков", 90, hours=1)
            raise _af_ban_response(AF_BANS[ip])

    # жёсткий флуд: >180 запросов в минуту с одного IP
    hits = _af_hit("flood", ip, path.split("/")[2] if len(path.split("/")) > 2 else path)
    if hits > 180:
        _af_ban(ip, "флуд запросами (>180/мин)", 85, hours=0.25)
        raise _af_ban_response(AF_BANS[ip])


app = FastAPI(title="Parser", docs_url=None, redoc_url=None, openapi_url=None)


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    # Антифрод работает до роутинга: бан и грубые боты режутся здесь,
    # не доходя до пароля, токенов и Discord.
    if AF_ENABLED and request.url.path.startswith("/api/"):
        try:
            _af_gate(request)
        except HTTPException as exc:
            headers = dict(SECURITY_HEADERS)
            headers.update({k: v for k, v in (exc.headers or {}).items()})
            headers["Cache-Control"] = "no-store"
            return JSONResponse(
                {"detail": exc.detail},
                status_code=exc.status_code,
                headers=headers,
            )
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
    # антифрод-бан перекрывает всё остальное
    af_ban = _af_ban_state(ip)
    if af_ban:
        raise _af_ban_response(af_ban)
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
        _af_ban(ip, f"перебор логинов/паролей ({len(q)} за {AUTH_WINDOW // 60} мин)", 95, hours=0.25)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Превышен лимит попыток входа/регистрации. Подождите 5 минут."
        )


def record_failed_auth(ip: str, kind: str = "auth") -> None:
    AUTH_ATTEMPTS[ip].append(time.time())
    # второй, независимый счётчик — чтобы обойти лимит не помогло
    res = _af_record_fail(f"auth:{_af_norm_ip(ip)}", kind)
    if res.get("banned"):
        # ответ с ретраем собираем явно: кириллица в заголовках/сети ломает HTTP
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Слишком много неудачных попыток. Доступ временно заблокирован антифродом.",
            headers={"Retry-After": str(max(1, int(res.get("until", _af_now()) - _af_now())))},
        )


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
    # антифрод: сколько аккаунтов живёт на этом IP прямо сейчас
    ip_mark = _af_ip_markers({}, ip)[0] if _af_ip_markers({}, ip) else ip
    active = _af_distinct("acct_ip", ip_mark, 86400)
    if len(active) >= AF_IP_LIMIT:
        _af_ban(ip, f"мультиаккаунт: {len(active)} аккаунтов с одного IP", 92, hours=1)
        raise _af_ban_response(AF_BANS[_af_norm_ip(ip)])


def enforce_api_rate_limit(request: Request) -> None:
    ip = _af_client_ip(request)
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
        "activity": [],
        "antifraud": {
            "salt": "",
            "log": [],
            "bans": {},
            "last_parse": {},
        },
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
        # антифрод-поля пользователя
        u.setdefault("af_score", 0)
        u.setdefault("af_strikes", 0)
        u.setdefault("af_trusted", False)
        u.setdefault("af_devices", {})
        u.setdefault("af_ips", {})
        u.setdefault("af_fails", 0)

    af = data.setdefault("antifraud", {})
    af.setdefault("salt", "")
    af.setdefault("log", [])
    af.setdefault("bans", {})
    af.setdefault("last_parse", {})
    if not isinstance(af.get("log"), list):
        af["log"] = []
    if not isinstance(af.get("bans"), dict):
        af["bans"] = {}
    # долгие баны, пережившие перезапуск
    now_ts = _af_now()
    for ip, entry in list(af["bans"].items()):
        if not isinstance(entry, dict):
            af["bans"].pop(ip, None)
            continue
        if float(entry.get("until", 0)) <= now_ts:
            af["bans"].pop(ip, None)
            continue
        AF_BANS.setdefault(ip, entry)

    # антифрод-поля слотов
    for a in data.get("accounts", []):
        if not isinstance(a, dict):
            continue
        a.setdefault("af_score", 0)
        a.setdefault("af_fail_streak", 0)
        a.setdefault("af_quarantined", False)
        a.setdefault("af_last_score", 0)
        # очистку токена делаем инлайн: _clean_discord_token объявлена ниже
        _tok = "".join(str(a.get("token", "") or "").split())
        if _tok.lower().startswith("bot"):
            _tok = _tok[3:]
        a.setdefault("token_hash", hashlib.sha256(_tok.strip().encode("utf-8")).hexdigest())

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


class AFUnbanRequest(BaseModel):
    ip: str


class AFTrustRequest(BaseModel):
    username: str
    trusted: bool = True


class AFSlotRequest(BaseModel):
    account_id: str
    action: str = "reset"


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
            # антифрод: поднятая сессия сразу привязана к текущему IP и устройству
            "af_ip": _af_norm_ip(ip),
            "af_fp": _af_device_fp(request),
            "af_anomalies": 0,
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


def _af_guard_session(request: Request, session_token: str) -> None:
    """Проверка живой сессии: переезд IP, смена устройства, скорость действий."""
    ip = _af_client_ip(request)
    banned = _af_ban_state(ip)
    if banned:
        raise _af_ban_response(banned)
    if not session_token:
        return
    sess = ACTIVE_SESSIONS.get(session_token)
    if not sess:
        return
    user_name = str(sess.get("username") or "")
    if not user_name or user_name == ADMIN_USERNAME:
        return
    fp = _af_device_fp(request)
    prev_ip = str(sess.get("af_ip") or "")
    prev_fp = str(sess.get("af_fp") or "")
    score = 0
    reasons: List[str] = []
    if prev_ip and prev_ip != ip:
        score += 25
        reasons.append(f"IP сессии сменился ({prev_ip} -> {ip})")
    if prev_fp and prev_fp != fp:
        score += 30
        reasons.append("сессию используют с другого устройства/клиента")
    if score == 0:
        sess["af_ip"] = ip
        sess["af_fp"] = fp
        return
    sess.setdefault("af_anomalies", 0)
    sess["af_anomalies"] = int(sess.get("af_anomalies", 0)) + 1
    if score >= 25:
        # cookie утёк или его гоняют с двух машин — закрываем сессию
        ACTIVE_SESSIONS.pop(session_token, None)
        data = init_storage()
        if data.get("admin_session") == session_token:
            data["admin_session"] = ""
        for u in data.get("users", []):
            if u.get("session_token") == session_token:
                u["session_token"] = ""
        _af_log(data, "session_hijack", ip, 100, reasons, user_name, "session")
        push_audit(data, "antifraud_session_kill", user_name, "; ".join(reasons)[:160], ip)
        try:
            save_storage(data)
        except Exception:
            pass
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Сессия закрыта антифродом: " + "; ".join(reasons[:2]) + ". Войдите заново.",
        )
    sess["af_ip"] = ip
    sess["af_fp"] = fp


def verify_session(
    request: Request,
    session_token: Optional[str] = Cookie(default=None, alias=SESSION_COOKIE_NAME)
) -> Dict[str, Any]:
    enforce_api_rate_limit(request)
    # антифрод: чужой cookie, «прыгающие» IP, смена устройства
    if AF_ENABLED:
        _af_guard_session(request, session_token or "")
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


def _issue_session(response: Response, username: str, role: str, ip: str, ua: str = "",
                   secure_cookie: bool = False, request: Optional[Request] = None) -> str:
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
        # антифрод-слепок сессии: с какого IP и устройства её выдали
        "af_ip": _af_norm_ip(ip),
        "af_fp": _af_device_fp(request) if request is not None else "",
        "af_anomalies": 0,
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
 
 
def _discord_super_properties() -> str:
    """X-Super-Properties, как у настоящего веб-клиента. Без него Discord режет
    запросы с 401/403 даже по живому токену и быстро его сжигает."""
    import base64 as _b64
    payload = {
        "os": "Windows",
        "browser": "Chrome",
        "device": "",
        "system_locale": "ru-RU",
        "browser_user_agent": _DISCORD_USER_AGENT,
        "browser_version": "131.0.0.0",
        "os_version": "10",
        "referrer": "",
        "referring_domain": "",
        "referrer_current": "",
        "referring_domain_current": "",
        "release_channel": "stable",
        "client_build_number": 350000,
        "client_event_source": None,
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return _b64.b64encode(raw).decode("ascii")


def _discord_headers(token: str, referer: str = "https://discord.com/channels/@me") -> Dict[str, str]:
    clean = _clean_discord_token(token)
    return {
        "Authorization": clean,
        "Content-Type": "application/json",
        "Accept": "*/*",
        "Accept-Language": "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
        "User-Agent": _DISCORD_USER_AGENT,
        "X-Discord-Locale": "ru-RU",
        "X-Discord-Timezone": "Europe/Berlin",
        "X-Super-Properties": _discord_super_properties(),
        "X-Debug-Options": "bugReporterEnabled",
        "Referer": referer,
        "Origin": "https://discord.com",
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
    blacklist: List[str],
    antifraud: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    clean_token = _clean_discord_token(token)
    if not clean_token:
        raise ValueError("Токен слота пустой.")

    # «паспорт» для антифрода: чем именно ходим в Discord
    af_info: Dict[str, Any] = {
        "token_fp": hashlib.sha256(clean_token.encode("utf-8")).hexdigest()[:24],
        "token_prefix": clean_token[:10],
        "token_len": len(clean_token),
        "token_format_ok": bool(AF_TOKEN_RE.match(clean_token)),
        "guild_id": "",
        "channel_id": "".join(str(stage_channel_id or "").split()),
        "stage_type": None,
        "guild_verified": False,
        "rate_limited": False,
        "forbidden": False,
        "gateway_denied": False,
        "captcha": False,
        "events": [],
    }
    if isinstance(antifraud, dict):
        antifraud.update(af_info)
        af_info = antifraud
 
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
                af_info["error_code"] = 401
                raise ValueError("Токен слота недействителен или устарел (401).")
            if resp.status == 403:
                af_info["forbidden"] = True
                af_info["error_code"] = 403
                raise ValueError("Нет доступа к каналу трибуны (403).")
            if resp.status == 404:
                af_info["error_code"] = 404
                raise ValueError("Канал трибуны не найден (404).")
            if resp.status == 429:
                af_info["rate_limited"] = True
                af_info["error_code"] = 429
                raise ValueError("Discord ограничил запросы с этого токена (429).")
            if resp.status != 200:
                af_info["error_code"] = resp.status
                raise ValueError(f"Ошибка Discord API при чтении канала: HTTP {resp.status}")

            channel_info = await resp.json()
            ch_type = channel_info.get("type")
            af_info["stage_type"] = ch_type
            if ch_type not in (13, 2, 5, 0):
                raise ValueError(f"Указанный канал не поддерживается для парсинга (type={ch_type}).")

            guild_id = "".join(str(channel_info.get("guild_id") or "").split())
            af_info["guild_id"] = guild_id
            if not guild_id:
                raise ValueError("Не удалось определить ID сервера для указанного канала.")
            channel_name = str(channel_info.get("name") or "Stage Channel").strip()

        guild_name = "Discord Server"
        try:
            async with session.get(f"{DISCORD_API_BASE}/guilds/{guild_id}", headers=headers, timeout=10) as g_resp:
                if g_resp.status == 200:
                    af_info["guild_verified"] = True
                    g_json = await g_resp.json()
                    guild_name = str(g_json.get("name") or guild_name).strip()
                elif g_resp.status == 403:
                    af_info["forbidden"] = True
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
    close_code: Optional[int] = None

    # Реальные properties: Discord сверяет их с UA из REST-запросов.
    # Заглушка ("os": "Windows") — самая частая причина 4003 Not authenticated.
    identify_props = {
        "os": "Windows",
        "browser": "Chrome",
        "device": "",
        "system_locale": "ru-RU",
        "browser_user_agent": _DISCORD_USER_AGENT,
        "browser_version": "131.0.0.0",
        "os_version": "10",
        "referrer": "",
        "referring_domain": "",
        "release_channel": "stable",
        "client_build_number": 350000,
    }
    if "is_bot" in clean_token or clean_token.startswith("Bot "):
        identify_props = {}

    try:
        async with websockets.connect(
            DISCORD_GATEWAY_URL,
            max_size=None,
            open_timeout=15,
            ping_interval=None,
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
                    "capabilities": 125,
                    "properties": identify_props,
                    "presence": {
                        "status": "online",
                        "since": 0,
                        "activities": [],
                        "afk": False,
                    },
                    "compress": False,
                },
            }
            await ws.send(json.dumps(identify_payload))

            guild_found = False
            sub_sent = False
            sub_sent_at: Optional[float] = None
            ready_at: Optional[float] = None
            members_requested_ids: set = set()
            last_voice_update_at: float = 0.0
            start_ts = time.time()

            async def send_subscriptions(force: bool = False):
                """op 14 — только ПОСЛЕ READY. Раньше — 4003/отказ сессии."""
                nonlocal sub_sent, sub_sent_at
                if sub_sent and not force:
                    return
                if ready_at is None and not force:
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
                            "guild_subscriptions": True,
                        },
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
                                "presences": False,
                            },
                        }))
                    except Exception:
                        pass

            try:
                while time.time() - start_ts < 14:
                    now = time.time()

                    try:
                        raw_msg = await asyncio.wait_for(ws.recv(), timeout=1.0)
                    except asyncio.TimeoutError:
                        # ждём READY; подписки и op 4 — только после него
                        if ready_at is not None and not sub_sent:
                            await send_subscriptions()
                        if ready_at is not None:
                            await request_missing_members()
                            if sub_sent_at and (now - sub_sent_at >= 2.0):
                                recent = (last_voice_update_at > 0 and (now - last_voice_update_at) < 1.5)
                                all_ready = all(
                                    (uid in members_map and "roles" in members_map[uid])
                                    for uid in voice_states_map
                                )
                                if not recent and (not voice_states_map or all_ready):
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
                    if event_type and len(af_info["events"]) < 20 and event_type not in af_info["events"]:
                        af_info["events"].append(str(event_type))

                    if op == 11:
                        continue
                    if op == 9:
                        # Invalid Session: повторять identify бессмысленно и опасно
                        gateway_error = "Gateway отклонил сессию (Invalid Session op 9)."
                        af_info["gateway_denied"] = True
                        close_code = 4003
                        break
                    if op == 7:
                        gateway_error = "Gateway запросил переподключение (Reconnect op 7)."
                        break

                    if event_type == "READY" and isinstance(data, dict):
                        ready_at = time.time()
                        user_obj = data.get("user") if isinstance(data.get("user"), dict) else {}
                        if user_obj.get("bot"):
                            af_info["is_bot_token"] = True
                        if data.get("required_action") or data.get("captcha_required"):
                            af_info["captcha"] = True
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

                    if ready_at is not None and sub_sent_at and (time.time() - sub_sent_at >= 2.0):
                        recent = (last_voice_update_at > 0 and (time.time() - last_voice_update_at) < 1.5)
                        all_ready = all(
                            (uid in members_map and "roles" in members_map[uid])
                            for uid in voice_states_map
                        )
                        if not recent and (not voice_states_map or all_ready):
                            break
            finally:
                stop_hb.set()
                hb_task.cancel()
                try:
                    await hb_task
                except asyncio.CancelledError:
                    pass

            if not guild_found and not voice_states_map and gateway_error:
                raise ValueError(gateway_error)
            if ready_at is None and not voice_states_map:
                # READY не пришёл — значит identify не принят
                gateway_error = "Gateway не подтвердил сессию (нет READY) — токен не подходит для user-подключения."
                af_info["gateway_denied"] = True
                raise ValueError(gateway_error)

    except websockets.exceptions.ConnectionClosed as e:
        # код закрытия может лежать в разных местах в зависимости от версии websockets
        code = (
            getattr(e, "code", None)
            or getattr(getattr(e, "rcvd", None), "code", None)
            or getattr(getattr(e, "sent", None), "code", None)
        )
        if code in (None, 1006):
            # 1006 — «соединение оборвалось»; настоящий код Discord обычно есть в тексте
            for known in (4003, 4004, 4008, 4009):
                if str(known) in str(e):
                    code = known
                    break
        close_code = code or close_code
        if close_code == 4004:
            af_info["gateway_denied"] = True
            af_info["error_code"] = 4004
            raise ValueError(
                "Discord закрыл Gateway с кодом 4004 (Authentication failed): "
                "для user-аккаунтов нужен gateway v10 — обновление уже в коде, "
                "перезапусти сервер и повтори."
            )
        if close_code in (4003, 4004):
            af_info["gateway_denied"] = True
            af_info["error_code"] = close_code
            raise ValueError(
                "Discord закрыл Gateway с кодом 4003 (Not authenticated): "
                "токен не подходит для user-подключения. Возьми токен из веб-клиента Discord "
                "в браузере и не используй его одновременно в другом месте."
            )
        raise ValueError(f"Ошибка WebSocket-подключения к Discord Gateway: {e} (код {close_code})")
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
        "formatted_text": "\n".join(lines),
        "members_list": [
            {
                "id": uid,
                "name": (
                    (members_map.get(uid) or {}).get("nick")
                    or (((members_map.get(uid) or {}).get("user") or {}).get("global_name"))
                    or (((members_map.get(uid) or {}).get("user") or {}).get("username"))
                    or ""
                ),
                "bot": bool((((members_map.get(uid) or {}).get("user") or {}).get("bot"))),
                "roles": [str(r) for r in ((members_map.get(uid) or {}).get("roles") or [])],
            }
            for uid in voice_states_map.keys()
        ][:500],
        # данные для антифрода — уже без самого токена
        "antifraud": {k: v for k, v in af_info.items() if k != "events"},
        "events": af_info.get("events", [])[:12],
    }



# ==============================================================================
# API АНТИФРОДА (журнал, баны, ручное управление)
# ==============================================================================

@app.get("/api/antifraud/status")
async def api_af_status(request: Request, sess: Dict[str, Any] = Depends(verify_session)):
    """Свой риск-скоринг видит каждый, чужой журнал — только админ."""
    data = init_storage()
    ip = _af_client_ip(request)
    me = find_user(data, sess["username"]) or {}
    is_admin = sess.get("role") == "admin"
    _af_blocklist_refresh()
    payload: Dict[str, Any] = {
        "enabled": AF_ENABLED,
        "thresholds": {"hold": AF_HOLD_THRESHOLD, "block": AF_BLOCK_THRESHOLD},
        "me": {
            "score": int(me.get("af_score", 0) or 0),
            "strikes": int(me.get("af_strikes", 0) or 0),
            "trusted": bool(me.get("af_trusted")),
            "devices": len(me.get("af_devices", {}) or {}),
            "ips": len(me.get("af_ips", {}) or {}),
            "fails": int(me.get("af_fails", 0) or 0),
        },
        "ip": ip,
        "hot": {
            "bans": len(AF_BANS),
            "events": len(AF_EVENTS),
            "blocklist_ips": len(AF_BLOCKLIST_CACHE.get("ips", set())),
            "blocklist_cidrs": len(AF_BLOCKLIST_CACHE.get("cidrs", [])),
        },
    }
    if is_admin:
        now = _af_now()
        payload["bans"] = [
            {**entry, "left_sec": max(0, int(float(entry.get("until", 0)) - now))}
            for entry in sorted(AF_BANS.values(), key=lambda e: -float(e.get("until", 0)))[:100]
        ]
        payload["log"] = list(reversed((data.get("antifraud", {}).get("log") or [])[-200:]))
        payload["slots"] = [
            {
                "id": a.get("id"),
                "label": a.get("label", ""),
                "username": a.get("username", ""),
                "status": a.get("status", "valid"),
                "af_score": int(a.get("af_score", 0) or 0),
                "af_last_score": int(a.get("af_last_score", 0) or 0),
                "af_fail_streak": int(a.get("af_fail_streak", 0) or 0),
                "af_quarantined": bool(a.get("af_quarantined")),
                "af_last_error": a.get("af_last_error", ""),
                "af_discord_age_days": a.get("af_discord_age_days", 0),
            }
            for a in data.get("accounts", [])
        ]
        payload["users"] = [
            {
                "username": u.get("username"),
                "af_score": int(u.get("af_score", 0) or 0),
                "af_strikes": int(u.get("af_strikes", 0) or 0),
                "af_trusted": bool(u.get("af_trusted")),
                "af_fails": int(u.get("af_fails", 0) or 0),
                "banned": bool(u.get("banned")),
            }
            for u in data.get("users", [])
        ]
    return payload


@app.post("/api/admin/antifraud/unban")
async def api_af_unban(payload: AFUnbanRequest, _: Dict[str, Any] = Depends(require_admin)):
    ok = _af_unban(payload.ip)
    data = init_storage()
    push_audit(data, "antifraud_unban", ADMIN_USERNAME, payload.ip, "")
    save_storage(data)
    return {"status": "ok", "was_banned": ok}


@app.post("/api/admin/antifraud/trust")
async def api_af_trust(payload: AFTrustRequest, _: Dict[str, Any] = Depends(require_admin)):
    data = init_storage()
    user = find_user(data, payload.username)
    if not user:
        raise HTTPException(status_code=404, detail="Пользователь не найден.")
    user["af_trusted"] = bool(payload.trusted)
    if payload.trusted:
        user["af_score"] = 0
        user["af_strikes"] = 0
    push_audit(data, "antifraud_trust", ADMIN_USERNAME, payload.username, "")
    save_storage(data)
    return {"status": "ok", "trusted": user["af_trusted"]}


@app.post("/api/admin/antifraud/slot")
async def api_af_slot(payload: AFSlotRequest, _: Dict[str, Any] = Depends(require_admin)):
    """Ручная правка слота: снять карантин, обнулить счётчики, сбросить статус."""
    data = init_storage()
    acc = next((a for a in data.get("accounts", []) if a.get("id") == payload.account_id), None)
    if not acc:
        raise HTTPException(status_code=404, detail="Слот не найден.")
    if payload.action == "reset":
        acc["af_score"] = 0
        acc["af_last_score"] = 0
        acc["af_fail_streak"] = 0
        acc["af_quarantined"] = False
        acc["af_last_error"] = ""
    elif payload.action == "quarantine":
        acc["af_quarantined"] = True
    elif payload.action == "unquarantine":
        acc["af_quarantined"] = False
        acc["af_fail_streak"] = 0
    elif payload.action == "invalidate":
        acc["status"] = "invalid"
    else:
        raise HTTPException(status_code=400, detail="Неизвестное действие.")
    push_audit(data, "antifraud_slot_" + payload.action, ADMIN_USERNAME, str(acc.get("id")), "")
    save_storage(data)
    return {"status": "ok", "action": payload.action}


@app.get("/api/antifraud/report")
async def api_af_report(sess: Dict[str, Any] = Depends(verify_session)):
    """Сводка по трибунам с пометкой «подозрительно» — видно и пользователю."""
    data = init_storage()
    stages = data.get("stage_history", {}) or {}
    out: List[Dict[str, Any]] = []
    for pid, snaps in stages.items():
        if not snaps:
            continue
        last = snaps[-1] if isinstance(snaps[-1], dict) else {}
        # резкие скачки численности = накрутка
        totals = [int(s.get("total", 0) or 0) for s in snaps[-12:] if isinstance(s, dict)]
        jump = 0
        if len(totals) >= 2:
            jump = max(abs(totals[i] - totals[i - 1]) for i in range(1, len(totals)))
        out.append({
            "profile_id": pid,
            "name": last.get("name", ""),
            "total": int(last.get("total", 0) or 0),
            "max_jump": jump,
            "suspicious": jump >= 25,
        })
    return {"stages": sorted(out, key=lambda x: -x["max_jump"])[:50]}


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

    # ---- антифрод: регистрация — самое дорогое действие для фрода ----
    data_af = init_storage()
    same_ip_users = _af_count("reg_ip", _af_hash(data_af, _af_norm_ip(ip)), 86400)
    af_extra = 0
    af_reasons: List[str] = []
    if same_ip_users:
        af_extra += min(30, same_ip_users * 10)
        af_reasons.append(f"регистраций с этого IP за сутки: {same_ip_users}")
    if AF_DISPOSABLE_RE.search(username.lower()):
        af_extra += 15
        af_reasons.append("логин похож на одноразовый")
    af = _af_check_request(
        request, "register", data_af, username="",
        extra_score=af_extra, extra_reasons=af_reasons,
        subject="register:" + _af_norm_ip(ip),
    )
    _af_hit("reg_ip", _af_hash(data_af, _af_norm_ip(ip)))

    if not LOGIN_RE.match(username):
        record_failed_auth(ip, "register_login")
        raise HTTPException(
            status_code=400,
            detail="Логин: 3–32 символа, латинские буквы, цифры, _ . -"
        )
    if username.lower() == ADMIN_USERNAME.lower():
        record_failed_auth(ip, "register_admin")
        raise HTTPException(status_code=400, detail="Этот логин зарезервирован.")

    problems = password_problems(password, username)
    if problems:
        record_failed_auth(ip, "register_password")
        raise HTTPException(status_code=400, detail="Пароль должен быть: " + "; ".join(problems) + ".")

    data = init_storage()
    if find_user(data, username):
        record_failed_auth(ip, "register_exists")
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
        # антифрод-профиль нового аккаунта
        "af_score": int(af.get("score", 0)),
        "af_devices": {_af_hash(data, af.get("fp", "")): now},
        "af_ips": {_af_hash(data, m): now for m in _af_ip_markers(data, ip)},
        "af_strikes": 0,
        "af_trusted": False,
        "af_created_ip": _af_hash(data, _af_norm_ip(ip)),
    }
    data["users"].append(new_user)
    get_user_profiles(data, username)
    push_audit(data, "register", username, account_id, ip)
    push_activity(data, "user", f"Новая регистрация: {username} ({account_id})")
    _af_hit("acct_ip", _af_ip_markers(data, ip)[0] if _af_ip_markers(data, ip) else ip, _af_hash(data, username))
    _af_log(data, "register", ip, int(af.get("score", 0)), af.get("reasons") or [], username, "register")
    save_storage(data)

    REGISTRATIONS[ip].append(time.time())
    token = _issue_session(response, username=username, role="user", ip=ip,
                           ua=request.headers.get("user-agent", ""), secure_cookie=is_https(request),
                           request=request)
    new_user["session_token"] = token
    save_storage(data)
    return {
        "status": "ok",
        "username": username,
        "role": "user",
        "account_id": account_id,
        "af_score": int(af.get("score", 0)),
    }


@app.post("/api/login")
async def api_login(payload: LoginRequest, request: Request, response: Response):
    ip = get_client_ip(request)
    check_auth_guard(ip)

    username = payload.username.strip()
    password = payload.password
    ua = request.headers.get("user-agent", "")

    data = init_storage()
    # ---- антифрод до проверки пароля (но после админа, его не ломаем) ----
    is_admin_login = (username == ADMIN_USERNAME and hmac.compare_digest(password, ADMIN_PASSWORD))
    if not is_admin_login:
        af = _af_check_request(
            request, "login", data, username=username,
            subject="login:" + _af_norm_ip(ip),
        )
        _af_hit("login_ip", _af_hash(data, _af_ip_markers(data, ip)[0] if _af_ip_markers(data, ip) else ip),
                _af_hash(data, username))
        _af_hit("acct_ip", _af_ip_markers(data, ip)[0] if _af_ip_markers(data, ip) else ip,
                _af_hash(data, username))

    if is_admin_login:
        token = _issue_session(response, username=ADMIN_USERNAME, role="admin", ip=ip, ua=ua,
                               secure_cookie=is_https(request), request=request)
        data["admin_session"] = token
        _af_log(data, "login", ip, 0, ["админ"], ADMIN_USERNAME, "login")
        save_storage(data)
        return {"status": "ok", "username": ADMIN_USERNAME, "role": "admin", "account_id": "ADMIN"}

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
        _af_note_success(data, username, "login")
        save_storage(data)
        token = _issue_session(response, username=user["username"], role=user.get("role", "user"),
                               ip=ip, ua=ua, secure_cookie=is_https(request), request=request)
        user["session_token"] = token
        save_storage(data)
        return {
            "status": "ok",
            "username": user["username"],
            "role": user.get("role", "user"),
            "account_id": user.get("account_id", ""),
            "af_score": int(user.get("af_score", 0) or 0),
        }

    # неудачный вход: считаем и, возможно, баним
    record_failed_auth(ip, "login")
    if user:
        user["af_fails"] = int(user.get("af_fails", 0) or 0) + 1
        _af_log(data, "fail", ip, 30, ["неверный пароль"], username, "login")
        try:
            save_storage(data)
        except Exception:
            pass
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
        record_failed_auth(ip, "password_change")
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
async def api_add_account(payload: AccountCreateRequest, request: Request,
                          sess: Dict[str, Any] = Depends(require_admin)):
    clean_token = _clean_discord_token(payload.token)
    if not clean_token:
        raise HTTPException(status_code=400, detail="Токен не может быть пустым.")

    data = init_storage()
    ip = _af_client_ip(request)

    # ---- антифрод: массовая заливка токенов, подделки, мусор ----
    tok_score, tok_reasons = _af_token_risk(data, sess["username"], ip, clean_token)
    af = _af_check_request(
        request, "token_add", data, username=sess["username"],
        extra_score=tok_score, extra_reasons=tok_reasons,
        subject="token:" + str(sess["username"]),
    )
    _af_hit("token_ip", _af_hash(data, _af_norm_ip(ip)), hashlib.sha256(clean_token.encode()).hexdigest()[:20])

    # один и тот же Discord-аккаунт повторно добавить нельзя
    token_hash = hashlib.sha256(clean_token.encode("utf-8")).hexdigest()
    if any(hashlib.sha256(_clean_discord_token(a.get("token", "")).encode("utf-8")).hexdigest() == token_hash
           for a in data["accounts"]):
        raise HTTPException(status_code=400, detail="Этот токен уже добавлен.")

    check_res = await check_discord_token(clean_token)
    if not check_res["valid"]:
        _af_hit("token_fail", _af_hash(data, sess["username"]), clean_token[:10])
        res = _af_record_fail("token:" + str(sess["username"]), "мёртвый токен")
        _af_log(data, "token_dead", ip, 40, [str(check_res.get("error", ""))[:100]], sess["username"], "token_add")
        save_storage(data)
        if res.get("banned"):
            raise _af_ban_response(AF_BANS[_af_norm_ip(ip)])
        raise HTTPException(status_code=400, detail=check_res["error"])

    # тот же Discord-аккаунт уже есть под другим токеном (перевыпуск) — не дублируем
    if any(str(a.get("user_id") or "") == str(check_res.get("user_id")) for a in data["accounts"]):
        raise HTTPException(status_code=400, detail="Аккаунт Discord с этим user_id уже добавлен в слоты.")

    new_acc = {
        "id": secrets.token_hex(6),
        "token": clean_token,
        "token_hash": token_hash,
        "label": (payload.label or "").strip() or check_res["username"],
        "username": check_res["username"],
        "user_id": check_res["user_id"],
        "status": "valid",
        "added_at": int(time.time()),
        "added_by": sess["username"],
        "added_ip_hash": _af_hash(data, _af_norm_ip(ip)),
        "af_score": int(af.get("score", 0)),
        "af_fail_streak": 0,
        "af_quarantined": False,
        "af_discord_age_days": round(_af_discord_account_age_days(clean_token) or 0, 1),
    }
    data["accounts"].append(new_acc)
    _af_log(data, "token_add", ip, int(af.get("score", 0)), af.get("reasons") or [], sess["username"], "token_add")
    save_storage(data)
    return {"status": "ok", "af_score": int(af.get("score", 0))}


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

    ip = _af_client_ip(request)

    # ---------------- АНТИФРОД ПЕРЕД ПАРСИНГОМ ----------------
    af_extra, af_reasons = _af_parse_risk(data, sess["username"], ip, account, profile)
    af_verdict = _af_check_request(
        request, "parse", data, username=sess["username"],
        extra_score=af_extra, extra_reasons=af_reasons,
        subject="parse:" + str(sess["username"]),
    )

    # быстрый пинг токена: мёртвый слот не гоняем по всему парсингу (и не врём UI)
    token_check = await check_discord_token(account["token"])
    if not token_check.get("valid"):
        _af_hit("token_fail", _af_hash(data, sess["username"]), account.get("id", ""))
        account["status"] = "invalid"
        account["af_fail_streak"] = int(account.get("af_fail_streak", 0) or 0) + 1
        account["af_last_error"] = str(token_check.get("error", ""))[:160]
        account["af_last_error_at"] = int(time.time())
        _af_log(data, "token_dead", ip, 55,
                ["токен слота не прошёл /users/@me", str(token_check.get("error", ""))[:80]],
                sess["username"], "parse")
        if account["af_fail_streak"] >= AF_MAX_FAILED_TOKENS:
            account["af_quarantined"] = True
        await run_in_threadpool(save_storage, data)
        raise HTTPException(
            status_code=400,
            detail="Токен слота недействителен — обнови его в разделе «Токены».",
        )

    # одноразовый серверный nonce: повторную отправку того же запроса не примем
    nonce = str(request.headers.get("x-af-nonce") or "")
    if not _af_nonce_check(nonce, "parse", "parse:" + str(sess["username"])):
        # первый раз nonce нет — выдаём его и просим повторить только если риск высокий
        if af_verdict.get("score", 0) >= 20 and sess.get("role") != "admin":
            raise _af_hold_response(int(af_verdict.get("score", 0)),
                                    af_verdict.get("reasons") or ["высокий риск запроса"],
                                    "parse", "parse:" + str(sess["username"]))

    # зазор между парсингами одного аккаунта
    last_parse_map = data.setdefault("antifraud", {}).setdefault("last_parse", {})
    last_parse = float(last_parse_map.get(sess["username"], 0) or 0)
    now_f = time.time()
    if last_parse and (now_f - last_parse) < AF_PARSE_GAP:
        await asyncio.sleep(AF_PARSE_GAP - (now_f - last_parse))
    last_parse_map[sess["username"]] = time.time()

    _af_hit("parse", sess["username"], profile.get("id", ""))
    _af_hit("stage", profile.get("id", ""), sess["username"])
    _af_hit("slot_touch", sess["username"], account.get("id", ""))

    af_probe: Dict[str, Any] = {}
    async with PARSE_SEMAPHORE:
        try:
            result = await asyncio.wait_for(
                parse_stage_channel(
                    token=account["token"],
                    stage_channel_id=profile["channel_id"],
                    target_role_id=profile["role_id"],
                    whitelist=data["whitelist"],
                    blacklist=data["blacklist"],
                    antifraud=af_probe,
                ),
                timeout=PARSE_TIMEOUT_SECONDS,
            )
        except asyncio.TimeoutError:
            account["af_fail_streak"] = int(account.get("af_fail_streak", 0) or 0) + 1
            _af_log(data, "parse_timeout", ip, 50, ["Discord не ответил за 45 с"], sess["username"], "parse")
            await run_in_threadpool(save_storage, data)
            raise HTTPException(status_code=504, detail="Discord не ответил вовремя — попробуйте ещё раз.")
        except ValueError as e:
            # причина приходит из parse_stage_channel (401/403/429/gateway) — отдаём её, а не 500
            account["af_fail_streak"] = int(account.get("af_fail_streak", 0) or 0) + 1
            account["af_last_error"] = str(e)[:160]
            account["af_last_error_at"] = int(time.time())
            if af_probe.get("error_code") == 401 or "недействителен" in str(e):
                account["status"] = "invalid"
            _af_log(data, "parse_error", ip, 60, [str(e)[:120]], sess["username"], "parse")
            push_audit(data, "parse_error", sess["username"], str(e)[:120], ip)
            await run_in_threadpool(save_storage, data)
            raise HTTPException(status_code=400, detail=str(e))
        except aiohttp.ClientError as e:
            _af_log(data, "parse_network", ip, 40, [str(e)[:120]], sess["username"], "parse")
            raise HTTPException(status_code=502, detail=f"Сеть или Discord недоступны: {e}")
        except Exception as e:
            _af_log(data, "parse_fail", ip, 50, [str(e)[:120]], sess["username"], "parse")
            raise HTTPException(status_code=502, detail=f"Ошибка парсинга: {e}")

        now_ts = int(time.time())
        data["parses_total"] = int(data.get("parses_total", 0)) + 1
        user = find_user(data, sess["username"])
        if user:
            user["parses_count"] = int(user.get("parses_count", 0)) + 1
            user["last_parse_at"] = now_ts

        # ---------------- АНТИФРОД ПОСЛЕ ПАРСИНГА ----------------
        af_result = _af_after_parse(data, sess["username"], ip, account, profile, result, af_probe)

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
            "af_score": af_result["score"],
        })
        result["metrics"] = metrics
        result["antifraud"] = af_result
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
        response = JSONResponse({"status": "ok", "result": result, "antifraud": af_result})
        response.set_cookie(
            key=SESSION_COOKIE_NAME, value=sess.get("token", ""),
            httponly=True, samesite="lax", secure=is_https(request),
            max_age=SESSION_TTL_SECONDS, path="/",
        )
        response.headers["X-AF-Score"] = str(af_result["score"])
        response.headers["X-AF-Nonce"] = _af_nonce_issue("parse", "parse:" + str(sess["username"]))
        return response


def _af_after_parse(data: Dict[str, Any], username: str, ip: str, account: Dict[str, Any],
                    profile: Dict[str, Any], result: Dict[str, Any],
                    probe: Dict[str, Any]) -> Dict[str, Any]:
    """Антифрод по результату: здоровье токена, содержимое трибуны, скорость."""
    score = 0
    reasons: List[str] = []
    now = int(time.time())

    probe = probe or {}
    if probe.get("rate_limited"):
        score += 35
        reasons.append("Discord режет запросы токена (429) — токен используют параллельно")
    if probe.get("captcha"):
        score += 40
        reasons.append("Discord требует капчу у токена")
    if probe.get("gateway_denied"):
        score += 45
        reasons.append("Gateway отклонил сессию (op 9)")
    if probe.get("is_bot_token"):
        score += 30
        reasons.append("в слот подсунут bot-токен")
    if not probe.get("guild_verified") and probe.get("forbidden"):
        score += 20
        reasons.append("у токена нет доступа к серверу (403)")

    # токен-«новичок»: аккаунт Discord младше месяца (snowflake -> дата регистрации)
    age_days = _af_discord_account_age_days(account.get("token") or "")
    if age_days is not None and age_days < 30:
        score += 20
        reasons.append(f"аккаунт Discord моложе месяца ({age_days:.0f} дн.)")

    # содержимое трибуны
    scan = _af_scan_members(result.get("members_list") or [])
    if scan["flagged_count"]:
        score += min(25, 5 + scan["flagged_count"] * 2)
        reasons.append(f"в трибуне подозрительных ников: {scan['flagged_count']}")
    if scan["bots"] > 3:
        score += 10
        reasons.append(f"в трибуне ботов: {scan['bots']}")

    # один и тот же слот дёргают с разных аккаунтов — «ферма»
    slot_users = _af_distinct("slot_touch", profile.get("id", ""), 3600)
    if len(slot_users) > AF_SAME_STAGE_USERS:
        score += 20
        reasons.append(f"трибуну за час парсили {len(slot_users)} аккаунтов")

    # мёртвый токен: 401 больше не пропускаем молча
    if probe.get("error_code") == 401:
        account["status"] = "invalid"
        score += 30
        reasons.append("токен ответил 401")

    if score == 0:
        account["af_fail_streak"] = 0
        account["af_last_ok_at"] = now
        account["status"] = account.get("status") or "valid"
        _af_note_success(data, username, "parse")

    account["af_score"] = min(100, int(account.get("af_score", 0) or 0) + score // 2)
    account["af_last_score"] = min(100, score)
    account["af_checked_at"] = now

    if score > 0:
        _af_log(data, "parse_result", ip, score, reasons, username, "parse")
    return {
        "score": min(100, score),
        "reasons": reasons,
        "scan": scan,
        "token": {k: v for k, v in probe.items() if k != "events"},
        "checked_at": now,
    }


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
            # антифрод: карантинный слот в мониторинг не пускаем
            if account.get("af_quarantined"):
                w["last_error"] = "Слот в карантине антифрода — мониторинг остановлен."
                w["running"] = False
                break
            af_probe: Dict[str, Any] = {}
            result = await asyncio.wait_for(
                parse_stage_channel(
                    token=account["token"],
                    stage_channel_id=profile["channel_id"],
                    target_role_id=profile["role_id"],
                    whitelist=data.get("whitelist", []),
                    blacklist=data.get("blacklist", []),
                    antifraud=af_probe,
                ),
                timeout=PARSE_TIMEOUT_SECONDS,
            )
            if af_probe.get("error_code") == 401:
                account["status"] = "invalid"
                account["af_fail_streak"] = int(account.get("af_fail_streak", 0) or 0) + 1
                if account["af_fail_streak"] >= AF_MAX_FAILED_TOKENS:
                    account["af_quarantined"] = True
                save_storage(data)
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
<html lang="ru" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="dark light">
<meta name="robots" content="noindex, nofollow">
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; script-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; connect-src 'self'; base-uri 'self'; form-action 'self'">
<title>Parser — панель управления</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<link rel="icon" type="image/png" href="/static/logo-square.png?v=2">
<link rel="stylesheet" href="/static/style.css?v=3">
<link rel="stylesheet" href="/static/interface.css?v=6">
<link rel="stylesheet" href="/static/motion.css?v=2">
<script src="/static/icons.js?v=4"></script>
<script src="/static/theme.js?v=4"></script>
<script>
/* Пока иконки не подхватились, в разметке стоят span[data-ico] без SVG.
   Как только icons.js готов — дорисовываем всё, что осталось пустым. */
document.addEventListener('DOMContentLoaded', function () {
    if (typeof window.PIcon !== 'function') { return; }
    document.querySelectorAll('.ico[data-ico]:empty').forEach(function (el) {
        var name = el.getAttribute('data-ico');
        var html = window.PIcon(name, el.className);
        if (html) { el.innerHTML = html; }
    });
});
</script>
<script>window.PIcon = (window.PIcon || function (n, c) { return '<span class="' + (c || 'ico') + '" data-ico="' + n + '"></span>'; });</script>
</head>

<body>

<!-- ================= ВХОД / РЕГИСТРАЦИЯ ================= -->
<div id="authView" class="auth-wrapper">
  <div class="auth-shell">

    <aside class="auth-aside">
      <div class="brand">
        <div class="logo-box"><img src="assets/logo-square.png" alt="Parser" width="28" height="28"></div>
        <div>
          <div class="brand-name">Parser</div>
          <div class="brand-sub">Stage Channel Toolkit</div>
        </div>
      </div>
      <h2>Участники трибун Discord в одном окне</h2>
      <p>Парсинг голосовых трибун, роли, White и Black List, личные профили и история запусков.</p>
      <ul class="auth-feats">
        <li><i data-ico="shieldCheck"></i><span>Пароли хранятся только как PBKDF2-хэш</span></li>
        <li><i data-ico="id"></i><span>Свой ID для каждого аккаунта</span></li>
        <li><i data-ico="bolt2"></i><span>Парсинг трибуны в один клик</span></li>
      </ul>
      <div class="foot">© Parser · доступ по логину и паролю</div>
    </aside>

    <div class="auth-main">
      <div class="auth-switch" role="tablist" aria-label="Вход или регистрация">
        <button type="button" id="modeLoginBtn" class="auth-mode-btn active" onclick="setAuthMode('login')">
          <i data-ico="login"></i> Вход
        </button>
        <button type="button" id="modeRegisterBtn" class="auth-mode-btn" onclick="setAuthMode('register')">
          <i data-ico="userPlus"></i> Регистрация
        </button>
      </div>

      <div id="authError" class="auth-error" role="alert"></div>

      <form id="loginForm" autocomplete="on">
        <h1>Вход в панель</h1>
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
          <input type="text" id="regUsername" class="input-field" placeholder="Латиница, цифры, _ . -" autocomplete="username" required>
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
        <p class="field-hint">Личный ID будет выдан автоматически после регистрации.</p>
        <button type="submit" id="regBtn" class="btn btn-primary btn-lg btn-block">
          <i data-ico="userPlus"></i> Зарегистрироваться
        </button>
      </form>
    </div>

  </div>
</div>

<!-- ================= ПАНЕЛЬ ================= -->
<div id="dashboardView" class="dashboard">

  <header class="topbar">
    <div class="topbar-left">
      <div class="brand">
        <div class="logo-box"><img src="assets/logo-square.png" alt="Parser" width="28" height="28"></div>
        <div>
          <div class="brand-name">Parser</div>
          <div class="brand-sub">Stage Channel Toolkit</div>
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
      <button onclick="loadState()" class="btn btn-outline btn-icon" title="Обновить данные" aria-label="Обновить данные"><i data-ico="refreshCw"></i></button>
      <button onclick="logout()" class="btn btn-outline btn-icon" title="Выйти" aria-label="Выйти"><i data-ico="logout"></i></button>
    </div>
  </header>

  <nav class="nav-tabs" id="mainNav" aria-label="Разделы панели">
    <button class="tab-btn active" data-tab="tab-parser" onclick="switchTab('tab-parser', this)" title="Парсинг трибуны">
      <i data-ico="radarSweep"></i> <span class="tab-txt">Парсинг</span>
    </button>
    <button class="tab-btn" data-tab="tab-profiles" onclick="switchTab('tab-profiles', this)" title="Профили трибун">
      <i data-ico="layers3"></i> <span class="tab-txt">Профили</span> <span class="count" id="countProfiles">0</span>
    </button>
    <button class="tab-btn" data-tab="tab-lists" onclick="switchTab('tab-lists', this)" title="White и Black List">
      <i data-ico="scale"></i> <span class="tab-txt">Списки</span>
    </button>
    <button class="tab-btn" data-tab="tab-history" onclick="switchTab('tab-history', this)" title="История парсингов">
      <i data-ico="historyClock"></i> <span class="tab-txt">История</span>
    </button>
    <button class="tab-btn is-sep" data-tab="tab-stage" id="stageTabBtn" onclick="switchTab('tab-stage', this)" title="Аналитика трибуны">
      <i data-ico="broadcast"></i> <span class="tab-txt">Аналитика</span> <span class="count count-soon">beta</span>
    </button>
    <button class="tab-btn" data-tab="tab-me" onclick="switchTab('tab-me', this)" title="Мой профиль">
      <i data-ico="userShield"></i> <span class="tab-txt">Профиль</span>
    </button>
    <button id="adminUsersTab" class="tab-btn is-sep" data-tab="tab-users" style="display:none" onclick="switchTab('tab-users', this)" title="Пользователи">
      <i data-ico="userGroup"></i> <span class="tab-txt">Люди</span> <span class="count" id="countUsers">0</span>
    </button>
    <button id="adminTokensTab" class="tab-btn" data-tab="tab-tokens" style="display:none" onclick="switchTab('tab-tokens', this)" title="Токены и слоты">
      <i data-ico="keyRound"></i> <span class="tab-txt">Токены</span> <span class="count" id="countTokens">0</span>
    </button>
    <button id="adminStatsTab" class="tab-btn" data-tab="tab-stats" style="display:none" onclick="switchTab('tab-stats', this)" title="Сводка по системе">
      <i data-ico="gauge3"></i> <span class="tab-txt">Сводка</span>
    </button>
  </nav>

  <main class="wrap">

    <!-- ---------- Парсинг ---------- -->
    <section id="tab-parser" class="tab-section active">
      <div class="page-head">
        <div>
          <h1><i data-ico="radarSweep"></i> Парсинг трибуны</h1>
          <p>Участники, роли, White List и поднятые руки — одним запуском.</p>
        </div>
        <div class="head-stats">
          <div class="hs"><b id="hbCount">0</b><span>на трибуне</span></div>
        </div>
      </div>

      <div class="grid-parser">
        <div class="black-card pad">
          <div class="card-label">Параметры запуска</div>
          <div style="margin-top:16px">
            <div class="input-group">
              <label for="selectSlot">Слот подключения</label>
              <select id="selectSlot" class="select-field"></select>
            </div>
            <div class="input-group">
              <label for="selectProfile">Профиль трибуны</label>
              <select id="selectProfile" class="select-field"></select>
            </div>
            <div id="profilePreview" class="kv" style="display:none;margin-bottom:16px">
              <div class="kv-row"><span class="k">Stage ID</span><span class="v mono" id="prevStage"></span></div>
              <div class="kv-row"><span class="k">Role ID</span><span class="v mono" id="prevRole"></span></div>
            </div>
            <button id="runParseBtn" onclick="runParser()" class="btn btn-primary btn-lg btn-block">
              <i data-ico="radarSweep"></i> Запустить парсинг
            </button>
            <div class="parse-status" id="parseStatus" data-kind="idle">
              <span class="ps-dot"></span>
              <div><b id="psTitle">Готово к запуску</b><span id="psSub">Слот и профиль выбраны — можно стартовать</span></div>
            </div>
          </div>
        </div>

        <div class="black-card pad">
          <div class="head-row">
            <div class="card-label">Результат</div>
            <div class="row-actions">
              <button onclick="toggleDrawer('membersDrawer', this)" class="btn btn-outline btn-sm btn-toggle" aria-expanded="false">
                <i data-ico="filter"></i> Фильтр <span class="chev-i"><i data-ico="chevron"></i></span>
              </button>
              <button onclick="toggleRaw()" class="btn btn-outline btn-sm" id="rawBtn"><i data-ico="terminalCmd"></i> Сырой текст</button>
              <button onclick="copyOut()" class="btn btn-outline btn-sm"><i data-ico="copy"></i> Копировать</button>
              <button onclick="saveTxt()" class="btn btn-outline btn-sm"><i data-ico="download"></i> .txt</button>
            </div>
          </div>

          <div id="metaLine" class="muted" style="display:none;margin-bottom:12px"></div>

          <div class="drawer" id="membersDrawer">
            <div class="drawer-inner">
              <div class="segmented" id="memberFilterSeg">
                <button class="active" onclick="setMemberFilter('all', this)">Все</button>
                <button onclick="setMemberFilter('role', this)">С ролью</button>
                <button onclick="setMemberFilter('wl', this)">White List</button>
                <button onclick="setMemberFilter('hand', this)">Руки</button>
              </div>
              <div class="search-box">
                <i data-ico="search"></i>
                <input type="text" id="memberSearch" placeholder="Поиск участника по имени" oninput="renderMembers(lastParse)">
              </div>
            </div>
          </div>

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
        <div>
          <h1><i data-ico="layers3"></i> Профили трибун</h1>
          <p>Каждая трибуна — ID канала и ID роли. Сохраните один раз и парсите в клик.</p>
        </div>
        <div class="head-stats">
          <div class="hs"><b id="profCount">0</b><span>профилей</span></div>
          <div class="hs"><b id="profReady">0</b><span>готовы</span></div>
        </div>
      </div>
      <div class="grid-2">
        <div class="black-card pad">
          <div class="card-label">Новая трибуна</div>
          <form id="profileForm" style="margin-top:16px">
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
          <div class="card-label">Сохранённые трибуны <span class="cl-badge" id="profCountBadge">0</span></div>
          <div class="list-toolbar" style="margin-top:16px">
            <div class="search-box">
              <i data-ico="search"></i>
              <input type="text" id="profSearch" placeholder="Поиск по названию или ID" oninput="filterProfiles()">
            </div>
            <div class="view-switch">
              <button class="vs-btn is-on" data-view="grid" onclick="setProfView('grid')" title="Плитка" aria-label="Плитка"><i data-ico="grid3"></i></button>
              <button class="vs-btn" data-view="list" onclick="setProfView('list')" title="Список" aria-label="Список"><i data-ico="listBullet"></i></button>
            </div>
          </div>
          <div id="profilesList" class="pcard-grid"></div>
        </div>
      </div>
    </section>

    <!-- ---------- Списки ---------- -->
    <section id="tab-lists" class="tab-section">
      <div class="page-head">
        <div>
          <h1><i data-ico="scale"></i> White и Black List</h1>
          <p>Белый список — свои, чёрный — те, кого помечаем отдельно.</p>
        </div>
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

    <!-- ---------- История ---------- -->
    <section id="tab-history" class="tab-section">
      <div class="page-head">
        <div>
          <h1><i data-ico="historyClock"></i> История парсингов</h1>
          <p>Каждый запуск: кто, когда, сколько на трибуне и что изменилось.</p>
        </div>
        <div class="row-actions">
          <button class="btn btn-outline btn-sm" onclick="loadHistory()"><i data-ico="refreshCw"></i> Обновить</button>
          <button class="btn btn-outline btn-sm" onclick="downloadHistoryCsv()"><i data-ico="fileCsv"></i> CSV</button>
        </div>
      </div>
      <div id="historyList" class="list-box"></div>
    </section>

    <!-- ---------- Аналитика трибуны ---------- -->
    <section id="tab-stage" class="tab-section">
      <div id="stageLocked" class="locked-screen" style="display:none">
        <div class="locked-card">
          <div class="locked-ico"><i data-ico="telescope2"></i></div>
          <span class="locked-badge">в разработке</span>
          <h2>Аналитика трибуны скоро появится</h2>
          <p>Собираем метрики по-новому: сессии захода людей, приход и уход по замерам,
             темп в минуту, пики и рекорды периода. Экран откроется, как только данные наберутся.</p>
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
        <div class="page-head">
          <div>
            <h1><i data-ico="broadcast"></i> Аналитика трибуны</h1>
            <p>Поток людей, сессии захода, темп и рекорды периода.</p>
          </div>
          <div class="row-actions">
            <select id="stageProfileSel" class="select-field" style="width:auto;min-width:170px" onchange="loadStageStats()"></select>
            <div class="segmented" id="stageRangeSeg">
              <button class="active" onclick="setStageRange(24, this)">24 ч</button>
              <button onclick="setStageRange(72, this)">3 дня</button>
              <button onclick="setStageRange(168, this)">7 дней</button>
              <button onclick="setStageRange(720, this)">30 дней</button>
            </div>
            <button class="btn btn-outline btn-icon" onclick="loadStageStats()" title="Обновить" aria-label="Обновить"><i data-ico="refreshCw"></i></button>
          </div>
        </div>

        <div class="watch-card" id="watchCard">
          <div class="watch-head">
            <div class="watch-title">
              <span class="watch-ico"><i data-ico="sensor"></i></span>
              <div>
                <h3>Живой мониторинг</h3>
                <p>Замер каждые несколько секунд: кто зашёл, кто вышел, как меняется онлайн.</p>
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
              <span>Нажмите «Следить» — здесь появится поток: кто поднялся, кто ушёл, сколько людей на трибуне прямо сейчас.</span>
            </div>
          </div>
        </div>

        <div class="stage-hero">
          <div class="hero-main">
            <div class="hero-top">
              <span class="eyebrow"><span class="live-dot"></span> онлайн сейчас</span>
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
              <span class="badge" id="sessionsBadge">0</span></div>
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
            <div class="panel-head"><div><h3><i data-ico="trophy"></i> Рекорды периода</h3></div></div>
            <div id="stageRecords" class="record-list"></div>
          </div>
          <div class="panel">
            <div class="panel-head"><div><h3><i data-ico="info"></i> Как читать</h3></div></div>
            <ul class="hint-list">
              <li><b>Сессия</b> — пока на трибуне есть люди. Пауза 15 минут закрывает сессию.</li>
              <li><b>Пришло и ушло</b> — по разнице участников между замерами одной сессии.</li>
              <li><b>Темп</b> — новые люди в минуту, считается по длительности сессии.</li>
              <li><b>Оборот</b> — сколько людей сменилось на одного зрителя.</li>
            </ul>
          </div>
        </div>
      </div>
    </section>

    <!-- ---------- Мой профиль ---------- -->
    <section id="tab-me" class="tab-section">
      <div class="page-head">
        <div>
          <h1><i data-ico="userShield"></i> Мой профиль</h1>
          <p>Данные аккаунта, пароль и активные сессии.</p>
        </div>
      </div>
      <div class="me-hero">
        <span class="avatar xl" id="meAvatar">?</span>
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
          <div class="kv" style="margin-top:8px">
            <div class="kv-row"><span class="k">Зарегистрирован</span><span class="v" id="meCreated">—</span></div>
            <div class="kv-row"><span class="k">Последний вход</span><span class="v" id="meLastLogin">—</span></div>
            <div class="kv-row"><span class="k">Ваш IP</span><span class="v mono" id="meIp">—</span></div>
            <div class="kv-row"><span class="k">Профилей трибун</span><span class="v" id="meProfiles">0</span></div>
            <div class="kv-row"><span class="k">Парсингов выполнено</span><span class="v" id="meParses">0</span></div>
          </div>
          <p class="muted" style="margin-top:12px">ID выдаётся автоматически при регистрации. Свой ID может задать только администратор.</p>
        </div>

        <div class="black-card pad">
          <div class="card-label">Смена пароля</div>
          <form id="pwForm" style="margin-top:16px">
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
          <div class="card-label" style="margin-top:24px">Мои сессии</div>
          <div id="mySessions" class="list-box" style="margin-top:12px"></div>
        </div>
      </div>
    </section>

    <!-- ---------- Пользователи (админ) ---------- -->
    <section id="tab-users" class="tab-section">
      <div class="page-head">
        <div>
          <h1><i data-ico="userGroup"></i> Пользователи</h1>
          <p>Профили, IP, сессии, баны и лимиты — только для администратора.</p>
        </div>
        <div class="row-actions">
          <button onclick="loadAdminUsers()" class="btn btn-outline btn-sm"><i data-ico="refreshCw"></i> Обновить</button>
        </div>
      </div>
      <div class="black-card pad">
        <div class="head-row">
          <div class="card-label">Список пользователей</div>
          <div class="head-right">
            <div class="search-box" style="flex:0 1 240px">
              <i data-ico="search"></i>
              <input type="text" id="userSearch" class="input-field" placeholder="Поиск по логину или ID" oninput="renderUsers()">
            </div>
            <div class="segmented" id="userFilterSeg">
              <button class="active" onclick="setUserFilter('all', this)">Все</button>
              <button onclick="setUserFilter('active', this)">Активные</button>
              <button onclick="setUserFilter('banned', this)">Забаненные</button>
            </div>
          </div>
        </div>
        <div class="metrics" id="adminUserMetrics" style="margin-bottom:16px">
          <div class="metric"><div class="metric-label"><i data-ico="userGroup"></i> Всего</div><div class="metric-value" id="auTotal">0</div></div>
          <div class="metric"><div class="metric-label"><i data-ico="signal"></i> Онлайн</div><div class="metric-value" id="auOnline">0</div><div class="metric-sub">активных сессий</div></div>
          <div class="metric"><div class="metric-label"><i data-ico="userBan"></i> Забанены</div><div class="metric-value" id="auBanned">0</div></div>
          <div class="metric"><div class="metric-label"><i data-ico="radarSweep"></i> Парсингов 24ч</div><div class="metric-value" id="auParses24">0</div></div>
          <div class="metric"><div class="metric-label"><i data-ico="calendar2"></i> Парсингов 7д</div><div class="metric-value" id="auParses7">0</div></div>
        </div>
        <div id="usersList" class="list-box"></div>
      </div>
    </section>

    <!-- ---------- Токены (админ) ---------- -->
    <section id="tab-tokens" class="tab-section">
      <div class="page-head">
        <div>
          <h1><i data-ico="keyRound"></i> Токены и слоты</h1>
          <p>Подключение аккаунтов Discord и проверка их состояния.</p>
        </div>
      </div>
      <div class="grid-2">
        <div class="black-card pad">
          <div class="card-label">Новый токен</div>
          <form id="tokenForm" style="margin-top:16px">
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
            <div class="card-label">Слоты</div>
            <div class="head-right">
              <span class="hs ok sm"><b id="tokCount">0 / 0</b><span>рабочих</span></span>
              <button onclick="verifyAllTokens()" class="btn btn-outline btn-sm"><i data-ico="shield2"></i> Проверить все</button>
            </div>
          </div>
          <div id="tokensList" class="pcard-grid"></div>
        </div>
      </div>
    </section>

    <!-- ---------- Сводка (админ) ---------- -->
    <section id="tab-stats" class="tab-section">
      <div class="page-head">
        <div>
          <h1><i data-ico="gauge3"></i> Сводка по системе</h1>
          <p>Пользователи, токены, парсинги и последние события.</p>
        </div>
      </div>
      <div class="grid-3" style="margin-bottom:16px">
        <div class="black-card pad">
          <div class="card-label">Пользователей</div>
          <div class="metric-value" id="statUsersCount" style="margin-top:8px">0</div>
        </div>
        <div class="black-card pad">
          <div class="card-label">Рабочие токены</div>
          <div class="metric-value" id="statTokensValid" style="margin-top:8px">0 / 0</div>
        </div>
        <div class="black-card pad">
          <div class="card-label">Сессии / парсинги</div>
          <div class="metric-value" id="statSessionsParses" style="margin-top:8px">0 / 0</div>
        </div>
      </div>
      <div class="black-card pad" style="margin-bottom:16px">
        <div class="head-row"><div class="card-label">Парсинги за неделю</div></div>
        <div id="statsDaysBox" class="chart"></div>
        <div id="statsDaysX" class="chart-x"></div>
      </div>
      <div class="grid-3" style="margin-bottom:16px">
        <div class="black-card pad">
          <div class="head-row"><div class="card-label">Топ по парсингам</div></div>
          <div id="statsTopUsers" class="list-box"></div>
        </div>
        <div class="black-card pad">
          <div class="head-row"><div class="card-label">Забаненные</div></div>
          <div id="statsBannedBox" class="list-box"></div>
        </div>
        <div class="black-card pad">
          <div class="head-row"><div class="card-label">Активность</div></div>
          <div id="statsActivityBox" class="list-box"></div>
        </div>
      </div>
      <div class="black-card pad">
        <div class="head-row"><div class="card-label">Сводка</div></div>
        <div id="statsSummaryBox" class="list-box"></div>
      </div>
    </section>

  </main>
</div>

<!-- ================= МОДАЛКА ПРОФИЛЯ ================= -->
<div id="profileModal" class="modal">
  <div class="modal-card">
    <button onclick="closeProfile()" class="btn btn-outline btn-icon modal-close" title="Закрыть" aria-label="Закрыть"><i data-ico="close"></i></button>
    <div id="profileModalBody"></div>
  </div>
</div>

<div id="toastWrap" class="toast-wrap" aria-live="polite"></div>
<div class="scroll-progress" id="scrollProgress"></div>


<script>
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
        el.innerHTML = '<span class="toast-ico">' + ico(ic) + '</span><span class="toast-msg">' + esc(msg) + '</span>';
        w.appendChild(el);
        if (w.children.length > 3) w.firstElementChild.remove();
        setTimeout(() => {
            el.classList.add('out');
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
        sec.classList.remove('active');
        void sec.offsetWidth;
        sec.classList.add('active');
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
        badge.textContent = isAdmin ? 'админ' : 'пользователь';
        badge.className = 'badge ' + (isAdmin ? 'b-admin' : 'b-role');

        document.getElementById('adminUsersTab').style.display = isAdmin ? 'inline-flex' : 'none';
        document.getElementById('adminTokensTab').style.display = isAdmin ? 'inline-flex' : 'none';
        document.getElementById('adminStatsTab').style.display = isAdmin ? 'inline-flex' : 'none';

        // статистика трибуны — пока только для админа, остальным заглушка «в разработке»
        const stageBtn = document.getElementById('stageTabBtn');
        if (stageBtn) {
            stageBtn.querySelector('.count-soon').textContent = isAdmin ? 'beta' : 'soon';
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
        role.textContent = u.role === 'admin' ? 'администратор' : 'пользователь';
        role.className = 'badge ' + (u.role === 'admin' ? 'b-admin' : 'b-role');
        document.getElementById('meCreated').textContent = u.created_at ? fmtDate(u.created_at) : '—';
        document.getElementById('meLastLogin').textContent = u.last_login_at ? fmtDate(u.last_login_at) : '—';
        document.getElementById('meIp').textContent = u.ip || '—';
        document.getElementById('meProfiles').textContent = state.profiles.length;
        document.getElementById('meParses').textContent = u.parses_count || 0;
        const created = u.created_at ? new Date(String(u.created_at).replace(' ', 'T')) : null;
        const okDate = created && !isNaN(created.getTime());
        const days = okDate ? Math.max(0, Math.round((Date.now() - created.getTime()) / 86400000)) : 0;
        if (okDate) document.getElementById('meDays').textContent = days;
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
                    <div class="bar-wrap"><div class="bar-pair"><div class="bar" style="height:${Math.max(Math.round(d.parses / max * 100), 2)}%"></div></div>
                    <div class="tip"><b>${esc(d.label)}</b><span>парсингов ${d.parses}</span><span>новых ${d.users}</span></div></div>`).join('');
                const x = document.getElementById('statsDaysX');
                if (x) x.innerHTML = o.days.map(d => `<span>${esc(d.label)}</span>`).join('');
            }
            const top = document.getElementById('statsTopUsers');
            if (top) {
                top.innerHTML = (o.top_users && o.top_users.length)
                    ? o.top_users.map((u, i) => `<div class="sum-row"><span><span class="rank">${i + 1}</span> ${esc(u.user)}</span><b>${u.parses}</b></div>`).join('')
                    : '<div class="empty"><h4>Пока нет парсингов</h4></div>';
            }
            const banned = document.getElementById('statsBannedBox');
            if (banned) {
                banned.innerHTML = (o.banned && o.banned.length)
                    ? o.banned.map(b => `<div class="sum-row"><span>${esc(b.username)}<em>${esc(b.ban_reason || 'без причины')}</em></span><b>${fmtDate(b.banned_at)}</b></div>`).join('')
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
                            <span class="badge mono">${esc(u.account_id)}</span>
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

    function closeProfile() { document.getElementById('profileModal').classList.remove('open'); }

    function toggleAcc(btn) {
        const body = btn.nextElementSibling;
        if (!body) return;
        const open = body.classList.toggle('open');
        btn.classList.toggle('is-open', open);
        btn.setAttribute('aria-expanded', open ? 'true' : 'false');
        if (open) PIcons(body);
    }
    window.toggleAcc = toggleAcc;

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
        modal.classList.add('open');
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
                    <div class="metric"><div class="metric-label"><i data-ico="radarSweep"></i> Парсингов</div>
                        <div class="metric-value">${u.parses_count}</div>
                        <div class="metric-sub">последний: ${u.last_parse_at ? fmtDate(u.last_parse_at) : '—'}</div></div>
                    <div class="metric"><div class="metric-label"><i data-ico="signal"></i> Сессий</div>
                        <div class="metric-value">${u.sessions.length}</div><div class="metric-sub">активных сейчас</div></div>
                    <div class="metric"><div class="metric-label"><i data-ico="layers3"></i> Профилей</div>
                        <div class="metric-value">${u.profiles.length}</div><div class="metric-sub">трибун настроено</div></div>
                    <div class="metric"><div class="metric-label"><i data-ico="gauge3"></i> Лимит / сутки</div>
                        <div class="metric-value">${u.parse_limit || '∞'}</div><div class="metric-sub">0 = без лимита</div></div>
                </div>

                <div class="acc-group">
                    <button class="acc-head" onclick="toggleAcc(this)" aria-expanded="false">
                        <span class="acc-ico"><i data-ico="scanFace"></i></span>
                        <span class="acc-title">Данные входа</span>
                        <span class="acc-chev"><i data-ico="chevron"></i></span>
                    </button>
                    <div class="acc-body">
                        <div class="acc-inner">
                        <div class="kv">
                            <div class="kv-row"><span class="k">IP</span><span class="v mono">${esc(u.last_ip || '—')}</span></div>
                            <div class="kv-row"><span class="k">Браузер</span><span class="v">${esc(shortUa(u.last_ua))}</span></div>
                            <div class="kv-row"><span class="k">UA</span><span class="v" style="font-size:11.5px;opacity:.7">${esc((u.last_ua || '—').slice(0, 110))}</span></div>
                            <div class="kv-row"><span class="k">Регистрация</span><span class="v">${fmtDate(u.created_at)}</span></div>
                            <div class="kv-row"><span class="k">Вход</span><span class="v">${fmtDate(u.last_login_at)}</span></div>
                            ${u.banned_by ? `<div class="kv-row"><span class="k">Забанил</span><span class="v">${esc(u.banned_by)}</span></div>` : ''}
                        </div>
                        </div>
                    </div>
                </div>

                <div class="acc-group">
                    <button class="acc-head" onclick="toggleAcc(this)" aria-expanded="false">
                        <span class="acc-ico"><i data-ico="userCog"></i></span>
                        <span class="acc-title">Управление доступом</span>
                        <span class="acc-chev"><i data-ico="chevron"></i></span>
                    </button>
                    <div class="acc-body">
                        <div class="acc-inner">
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
                </div>

                <div class="acc-group">
                    <button class="acc-head" onclick="toggleAcc(this)" aria-expanded="false">
                        <span class="acc-ico"><i data-ico="signal"></i></span>
                        <span class="acc-title">Сессии</span>
                        <span class="badge" style="margin-left:auto;margin-right:8px">${u.sessions.length}</span>
                        <span class="acc-chev"><i data-ico="chevron"></i></span>
                    </button>
                    <div class="acc-body">
                        <div class="acc-inner">
                <div class="list-box">
                    ${u.sessions.length ? u.sessions.map(s => `
                        <div class="row-card"><div class="row-main">
                            <div class="row-title mono">${esc(s.ip)}</div>
                            <div class="row-sub">${esc(shortUa(s.ua))} · активность ${fmtDate(s.last_seen)}</div>
                        </div><div class="row-actions"><span class="live-dot"></span></div></div>`).join('')
                    : `<div class="empty"><div class="empty-ico">${ico('monitor')}</div><h4>Нет активных сессий</h4></div>`}
                </div>

                <div class="card-label" style="margin-top:20px">Профили (${u.profiles.length})</div>
                <div class="list-box" style="margin-top:10px">
                    ${u.profiles.length ? u.profiles.map(p => `
                        <div class="row-card"><div class="row-main">
                            <div class="row-title">${esc(p.name)}</div>
                            <div class="row-sub mono">stage ${esc(p.channel_id)} · role ${esc(p.role_id)}</div>
                        </div></div>`).join('')
                    : `<div class="empty"><div class="empty-ico">${ico('layers3')}</div><h4>Профилей нет</h4></div>`}
                </div>
                <p class="muted" style="margin-top:12px">ID может задать только администратор: 3–24 символа, латиница, цифры, _ и -.</p>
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
                <div class="sum-row"><span>${r[0]}</span><b>${r[1]}</b></div>`).join('');

            const act = (st.activity || []).map(a => `
                <div class="act"><i data-ico="pulse2"></i><div><p>${esc(a.text)}</p><span>${fmtDate(a.at)}</span></div></div>`).join('');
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
                const r0 = 32, c = 2 * Math.PI * r0;
                return `<div class="ring" style="--i:${i}">
                    <svg viewBox="0 0 80 80"><circle class="ring-bg" cx="40" cy="40" r="${r0}"></circle>
                    <circle class="ring-fg" cx="40" cy="40" r="${r0}" style="stroke-dasharray:${c};stroke-dashoffset:${c};--target:${c - (c * Math.min(100, r.val)) / 100}"></circle>
                    <text class="ring-val" x="40" y="42" text-anchor="middle">${r.txt}</text>
                    <text class="ring-lab" x="40" y="54" text-anchor="middle">${r.label}</text></svg>
                </div>`;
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
            chart.innerHTML = `<div class="chart-empty"><i data-ico="chartArea"></i>
                <span>Нет данных — запустите парсинг несколько раз</span></div>`;
            xlab.innerHTML = '';
            return;
        }
        const maxV = Math.max(1, ...series.map(s => Math.max(s.joined, s.left)));
        const show = series.slice(-24);
        chart.innerHTML = show.map((s, i) => {
            const hIn = (s.joined / maxV) * 100;
            const hOut = (s.left / maxV) * 100;
            return `<div class="bar-wrap" style="--i:${i}">
                <div class="bar-pair">
                    <div class="bar joined" style="height:${Math.max(hIn, 1.5)}%"></div>
                    <div class="bar left" style="height:${Math.max(hOut, 1.5)}%"></div>
                </div>
                <div class="tip"><b>${esc(s.label)}</b><span>пришло ${s.joined}</span>
                    <span>ушло ${s.left}</span><span>на трибуне ${s.avg_total}</span></div>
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
                <stop offset="0%" stop-color="var(--acc)" stop-opacity=".22"/>
                <stop offset="100%" stop-color="var(--acc)" stop-opacity="0"/>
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
            lastParse = d;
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

    let memberFilter = 'all';
    let lastParse = null;

    function setMemberFilter(v, btn) {
        memberFilter = v;
        document.querySelectorAll('#memberFilterSeg button').forEach(b => b.classList.toggle('active', b === btn));
        renderMembers(lastParse);
    }

    function toggleDrawer(id, btn) {
        const d = document.getElementById(id);
        if (!d) return;
        const open = d.classList.toggle('open');
        if (btn) {
            btn.classList.toggle('is-open', open);
            btn.setAttribute('aria-expanded', open ? 'true' : 'false');
        }
    }
    window.toggleDrawer = toggleDrawer;
    window.setMemberFilter = setMemberFilter;

    function renderMembers(d) {
        const board = document.getElementById('memberBoard');
        if (!board) return;
        if (!d) { board.innerHTML = ''; return; }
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
        const q = ((document.getElementById('memberSearch') || {}).value || '').trim().toLowerCase();
        const shown = all.filter(line => {
            const m = line.match(/\d{15,}/);
            const id = m ? m[0] : '';
            if (memberFilter === 'role' && !has(withRole, line, id)) return false;
            if (memberFilter === 'wl' && !has(wl, line, id)) return false;
            if (memberFilter === 'hand' && !has(hands, line, id)) return false;
            if (q && line.toLowerCase().indexOf(q) < 0) return false;
            return true;
        });
        if (!shown.length) {
            board.innerHTML = '<div class="mb-head"><div class="mb-title">' + ico('userGroup') +
                ' Участники <span class="mb-count">0</span></div></div>' +
                '<div class="empty"><div class="empty-ico">' + ico('search') + '</div><h4>Никого не нашлось</h4>' +
                '<p>Сбросьте фильтр или измените запрос.</p></div>';
            PIcons(board);
            return;
        }
        board.innerHTML =
            '<div class="mb-head"><div class="mb-title">' + ico('userGroup') + ' Участники <span class="mb-count">' + shown.length + '</span></div>' +
            '<div class="mb-legend"><span class="lgd role">с ролью ' + withRole.length + '</span>' +
            '<span class="lgd wl">WL ' + wl.length + '</span>' +
            '<span class="lgd hand">рука ' + hands.length + '</span></div></div>' +
            '<div class="mb-list">' + shown.slice(0, 120).map((line, i) => {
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
            '<div class="mb-foot">показано ' + Math.min(120, shown.length) + ' из ' + total + ' на трибуне' +
            (shown.length !== all.length ? ' · отфильтровано ' + (all.length - shown.length) : '') + '</div>';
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

/* ================= анимационный слой ================= */
(function () {
    'use strict';

    var bar = document.getElementById('scrollProgress');
    var doc = document.documentElement;

    function onScroll() {
        if (!bar) return;
        var max = doc.scrollHeight - window.innerHeight;
        var p = max > 0 ? Math.min(1, Math.max(0, window.scrollY / max)) : 0;
        bar.style.transform = 'scaleX(' + p.toFixed(4) + ')';
    }
    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('resize', onScroll);
    onScroll();

    /* каскад для динамически добавленных строк */
    var seq = 0;
    if (window.MutationObserver) {
        var mo = new MutationObserver(function (recs) {
            for (var i = 0; i < recs.length; i++) {
                var added = recs[i].addedNodes;
                for (var j = 0; j < added.length; j++) {
                    var n = added[j];
                    if (n.nodeType !== 1) continue;
                    if (n.classList && (n.classList.contains('row-card') || n.classList.contains('hist-row') ||
                        n.classList.contains('mchip') || n.classList.contains('session') ||
                        n.classList.contains('pcard') || n.classList.contains('sum-row'))) {
                        n.style.setProperty('--i', (seq++ % 14));
                    }
                }
            }
        });
        mo.observe(document.body, { childList: true, subtree: true });
    }

    /* появление страницы */
    requestAnimationFrame(function () { document.body.classList.add('ready'); });
})();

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
    # на Vercel/Render папка static может лежать рядом с main.py, а не в BASE_DIR
    if not path.exists():
        for candidate in (
            Path(__file__).resolve().parent / "static" / filename,
            Path(os.getcwd()) / "static" / filename,
        ):
            if candidate.exists():
                path = candidate
                break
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
