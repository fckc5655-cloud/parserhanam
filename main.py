"""
================================================================================
DISCORD STAGE CHANNEL PARSER — ПАНЕЛЬ УПРАВЛЕНИЯ (PER-USER PROFILES + PARSER)
================================================================================

1. УСТАНОВКА ЗАВИСИМОСТЕЙ:
   pip install fastapi uvicorn aiohttp websockets pydantic

2. ЗАПУСК:
   uvicorn main:app --host 0.0.0.0 --port 8000
================================================================================
"""

import os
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
import json
import secrets
import time
from collections import defaultdict, deque
from typing import Any, Deque, Dict, List, Optional

import aiohttp
import websockets
from fastapi import Cookie, Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

# ==============================================================================
# КОНФИГУРАЦИЯ И БЕЗОПАСНОСТЬ
# ==============================================================================

ADMIN_USERNAME = "eurobass"
ADMIN_PASSWORD = "sosal"
DATA_FILE = STORAGE_DIR / "data.json"
SESSION_COOKIE_NAME = "parser_session"
SESSION_TTL_SECONDS = 86400 * 7

DISCORD_API_BASE = "https://discord.com/api/v9"
DISCORD_GATEWAY_URL = "wss://gateway.discord.gg/?v=9&encoding=json"

# {session_token: {"username": ..., "role": ..., "exp": ..., "ip": ...}}
ACTIVE_SESSIONS: Dict[str, Dict[str, Any]] = {}

# Защита от брутфорса и флуда: {ip: deque[timestamps]}
AUTH_ATTEMPTS: Dict[str, Deque[float]] = defaultdict(deque)
API_RATE_LIMIT: Dict[str, Deque[float]] = defaultdict(deque)
BLOCKED_IPS: Dict[str, float] = {}

app = FastAPI(title="Parser", docs_url=None, redoc_url=None)


# ==============================================================================
# ЗАЩИТА ОТ БРУТФОРСА, RATE LIMIT И ХЭШИРОВАНИЕ
# ==============================================================================

def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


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
    while q and now - q[0] > 300:
        q.popleft()
    if len(q) >= 8:
        BLOCKED_IPS[ip] = now + 300
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Превышен лимит попыток входа/регистрации. Подождите 5 минут."
        )


def record_failed_auth(ip: str) -> None:
    AUTH_ATTEMPTS[ip].append(time.time())


def enforce_api_rate_limit(request: Request) -> None:
    ip = get_client_ip(request)
    now = time.time()
    q = API_RATE_LIMIT[ip]
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= 90:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Слишком много запросов в минуту. Снизьте частоту."
        )
    q.append(now)


def hash_password(password: str, salt: Optional[str] = None) -> str:
    if salt is None:
        salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 150_000).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    if "$" not in stored_hash:
        return False
    salt, expected = stored_hash.split("$", 1)
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 150_000).hex()
    return secrets.compare_digest(actual, expected)


# ==============================================================================
# ХРАНИЛИЩЕ (data.json) И ПРОФИЛИ ПОЛЬЗОВАТЕЛЕЙ
# ==============================================================================

def _default_data() -> Dict[str, Any]:
    return {
        "users": [],
        "accounts": [],
        "user_profiles": {},
        "whitelist": [],
        "blacklist": [],
        "parses_total": 0
    }


def save_storage(data: Dict[str, Any]) -> None:
    STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    temp_file = STORAGE_DIR / f"data_{secrets.token_hex(6)}.json.tmp"
    with open(temp_file, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(temp_file, DATA_FILE)


def init_storage() -> Dict[str, Any]:
    default_data = _default_data()
    if not DATA_FILE.exists():
        try:
            save_storage(default_data)
        except Exception:
            pass
        return default_data
    try:
        with open(DATA_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            return default_data
        for key, val in default_data.items():
            if key not in data:
                data[key] = val

        if isinstance(data.get("profiles"), list) and data["profiles"]:
            up = data.setdefault("user_profiles", {})
            admin_list = up.setdefault(ADMIN_USERNAME, [])
            existing_ids = {p.get("id") for p in admin_list if isinstance(p, dict)}
            for p in data["profiles"]:
                if isinstance(p, dict) and p.get("id") not in existing_ids:
                    admin_list.append(p)
            data["profiles"] = []
            try:
                save_storage(data)
            except Exception:
                pass

        return data
    except Exception:
        return default_data


def get_user_profiles(data: Dict[str, Any], username: str) -> List[Dict[str, Any]]:
    up = data.setdefault("user_profiles", {})
    if username not in up or not isinstance(up[username], list):
        up[username] = []
    return up[username]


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


# ==============================================================================
# АВТОРИЗАЦИЯ И ПРОВЕРКА ПРАВ АДМИНИСТРАТОРА
# ==============================================================================

def verify_session(
    request: Request,
    session_token: Optional[str] = Cookie(default=None, alias=SESSION_COOKIE_NAME)
) -> Dict[str, Any]:
    enforce_api_rate_limit(request)
    if not session_token or session_token not in ACTIVE_SESSIONS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Требуется вход или регистрация"
        )
    sess = ACTIVE_SESSIONS[session_token]
    if sess["exp"] < time.time():
        del ACTIVE_SESSIONS[session_token]
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Сессия истекла, войдите снова"
        )
    return sess


def require_admin(sess: Dict[str, Any] = Depends(verify_session)) -> Dict[str, Any]:
    if sess.get("role") != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Доступ разрешён только администратору"
        )
    return sess


def _issue_session(response: Response, username: str, role: str, ip: str) -> None:
    token = secrets.token_urlsafe(32)
    ACTIVE_SESSIONS[token] = {
        "username": username,
        "role": role,
        "ip": ip,
        "exp": time.time() + SESSION_TTL_SECONDS
    }
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        max_age=SESSION_TTL_SECONDS
    )


# ==============================================================================
# DISCORD REST + GATEWAY ПАРСЕР ТРИБУНЫ
# ==============================================================================

def _discord_headers(token: str) -> Dict[str, str]:
    clean = token.strip()
    if clean.lower().startswith("bot "):
        clean = clean[4:].strip()
    return {
        "Authorization": clean,
        "Content-Type": "application/json",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "X-Super-Properties": "eyJvcyI6IldpbmRvd3MiLCJicm93c2VyIjoiQ2hyb21lIiwiZGV2aWNlIjoiIn0="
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
    if not uid:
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
        if uid:
            prev = target_map.get(uid, {})
            merged_user = {**(prev.get("user") if isinstance(prev.get("user"), dict) else {}), **u}
            merged = {**prev, **m}
            if merged_user:
                merged["user"] = merged_user
            if "roles" not in m and "roles" in prev:
                merged["roles"] = prev["roles"]
            target_map[uid] = merged


def _ingest_member_list_entry(
    entry: Any,
    stage_channel_id: str,
    voice_states_map: Dict[str, Dict[str, Any]],
    members_map: Dict[str, Dict[str, Any]]
) -> bool:
    if not isinstance(entry, dict):
        return False
    member_obj = entry.get("member") if isinstance(entry.get("member"), dict) else entry
    if not isinstance(member_obj, dict):
        return False
    user_obj = member_obj.get("user") if isinstance(member_obj.get("user"), dict) else {}
    uid = str(user_obj.get("id") or member_obj.get("user_id") or entry.get("id") or "").strip()
    if not uid or not uid.isdigit():
        return False

    m_copy = dict(member_obj)
    if not isinstance(m_copy.get("user"), dict) or not m_copy["user"].get("id"):
        merged_u = dict(user_obj)
        merged_u["id"] = uid
        m_copy["user"] = merged_u
    _extract_members({"members": [m_copy]}, members_map)

    prev_vs = voice_states_map.get(uid, {})
    merged_vs = {
        **prev_vs,
        "user_id": uid,
        "channel_id": prev_vs.get("channel_id") or stage_channel_id,
    }
    if "request_to_speak_timestamp" in entry and entry.get("request_to_speak_timestamp"):
        merged_vs["request_to_speak_timestamp"] = entry["request_to_speak_timestamp"]
    voice_states_map[uid] = merged_vs
    return True


def _extract_member_list_update(
    data: Dict[str, Any],
    stage_channel_id: str,
    voice_states_map: Dict[str, Dict[str, Any]],
    members_map: Dict[str, Dict[str, Any]]
) -> bool:
    added_any = False

    ops = data.get("ops")
    if isinstance(ops, list):
        for op_item in ops:
            if not isinstance(op_item, dict):
                continue
            op_name = str(op_item.get("op") or "").upper()
            if op_name == "SYNC":
                for row in op_item.get("items") or []:
                    if _ingest_member_list_entry(row, stage_channel_id, voice_states_map, members_map):
                        added_any = True
            elif op_name in ("INSERT", "UPDATE"):
                if "item" in op_item:
                    if _ingest_member_list_entry(op_item.get("item"), stage_channel_id, voice_states_map, members_map):
                        added_any = True
                for row in op_item.get("items") or []:
                    if _ingest_member_list_entry(row, stage_channel_id, voice_states_map, members_map):
                        added_any = True

    for row in data.get("items") or []:
        if _ingest_member_list_entry(row, stage_channel_id, voice_states_map, members_map):
            added_any = True

    return added_any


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
                timeout=12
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
                    await asyncio.sleep(min(retry_after, 4.0))
                    continue
                return None
        except Exception:
            if attempt == 0:
                await asyncio.sleep(0.35)
    return None


async def parse_stage_channel(
    token: str,
    stage_channel_id: str,
    target_role_id: str,
    whitelist: List[str],
    blacklist: List[str]
) -> Dict[str, Any]:
    clean_token = token.strip()
    if clean_token.lower().startswith("bot "):
        clean_token = clean_token[4:].strip()

    stage_channel_id = str(stage_channel_id).strip()
    target_role_id = str(target_role_id).strip()
    whitelist_set = {str(x).strip() for x in whitelist if str(x).strip()}
    blacklist_set = {str(x).strip() for x in blacklist if str(x).strip()}
    headers = _discord_headers(clean_token)

    voice_states_map: Dict[str, Dict[str, Any]] = {}
    members_map: Dict[str, Dict[str, Any]] = {}

    async with aiohttp.ClientSession() as session:
        async with session.get(f"{DISCORD_API_BASE}/channels/{stage_channel_id}", headers=headers, timeout=15) as resp:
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

            guild_id = str(channel_info.get("guild_id") or "").strip()
            if not guild_id:
                raise ValueError("Не удалось определить ID сервера для указанного канала.")
            channel_name = channel_info.get("name") or "Stage Channel"

        guild_name = "Discord Server"
        try:
            async with session.get(f"{DISCORD_API_BASE}/guilds/{guild_id}", headers=headers, timeout=12) as g_resp:
                if g_resp.status == 200:
                    g_json = await g_resp.json()
                    guild_name = g_json.get("name") or guild_name
        except Exception:
            pass

        try:
            async with session.get(f"{DISCORD_API_BASE}/stage-instances/{stage_channel_id}", headers=headers, timeout=8) as s_resp:
                if s_resp.status == 200:
                    s_data = await s_resp.json()
                    if isinstance(s_data, dict) and s_data.get("topic"):
                        channel_name = f"{channel_name} ({s_data.get('topic')})"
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
                                    m_obj["user"] = {"id": str(item["user_id"])}
                                _extract_members({"members": [m_obj]}, members_map)
        except Exception:
            pass

    gateway_error: Optional[str] = None
    events_seen: List[str] = []
    channel_ranges = [[0, 99], [100, 199], [200, 299], [300, 399]]

    try:
        async with websockets.connect(
            DISCORD_GATEWAY_URL,
            max_size=None,
            open_timeout=20,
            ping_interval=None
        ) as ws:
            hello_raw = await asyncio.wait_for(ws.recv(), timeout=15)
            hello_data = json.loads(hello_raw)
            if hello_data.get("op") != 10:
                raise ValueError("Некорректный HELLO от Discord Gateway.")

            heartbeat_interval_ms = (hello_data.get("d") or {}).get("heartbeat_interval", 41250)
            heartbeat_sec = max(8.0, min(45.0, heartbeat_interval_ms / 1000.0))
            stop_hb = asyncio.Event()
            last_seq: Optional[int] = None

            async def heartbeat_loop():
                await asyncio.sleep(min(2.0, heartbeat_sec * 0.25))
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
                    "capabilities": 16381,
                    "properties": {
                        "os": "Windows",
                        "browser": "Chrome",
                        "device": "",
                        "system_locale": "ru-RU",
                        "browser_user_agent": headers["User-Agent"],
                        "client_build_number": 340000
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
                            "guild_subscriptions": True,
                            "channels": {
                                stage_channel_id: channel_ranges
                            }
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
                while time.time() - start_ts < 28:
                    now = time.time()
                    if not sub_sent and (now - start_ts >= 1.0):
                        await send_subscriptions()

                    try:
                        raw_msg = await asyncio.wait_for(ws.recv(), timeout=1.0)
                    except asyncio.TimeoutError:
                        await request_missing_members()
                        if sub_sent_at and (now - sub_sent_at >= 7.5):
                            recent_activity = (last_voice_update_at > 0 and (now - last_voice_update_at) < 2.2)
                            all_members_ready = all(
                                (uid in members_map and "roles" in members_map[uid])
                                for uid in voice_states_map
                            )
                            if not recent_activity and (not voice_states_map or all_members_ready or (now - sub_sent_at >= 14.0)):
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
                            if isinstance(g, dict) and str(g.get("id") or "") == guild_id:
                                guild_found = True
                                guild_name = g.get("name") or (g.get("properties") or {}).get("name") or guild_name
                                _extract_voice_states(g, stage_channel_id, voice_states_map)
                                _extract_members(g, members_map)
                                if voice_states_map:
                                    last_voice_update_at = time.time()
                        await send_subscriptions(force=True)
                        await request_missing_members()

                    elif event_type == "GUILD_CREATE" and isinstance(data, dict):
                        if str(data.get("id") or "") == guild_id:
                            guild_found = True
                            guild_name = data.get("name") or (data.get("properties") or {}).get("name") or guild_name
                            _extract_voice_states(data, stage_channel_id, voice_states_map)
                            _extract_members(data, members_map)
                            if voice_states_map:
                                last_voice_update_at = time.time()
                            await send_subscriptions(force=True)
                            await request_missing_members()

                    elif event_type == "GUILD_MEMBER_LIST_UPDATE" and isinstance(data, dict):
                        if str(data.get("guild_id") or "") == guild_id:
                            ch_upd = str(data.get("channel_id") or "").strip()
                            if not ch_upd or ch_upd == stage_channel_id:
                                guild_found = True
                                if _extract_member_list_update(data, stage_channel_id, voice_states_map, members_map):
                                    last_voice_update_at = time.time()
                                    await request_missing_members()

                    elif event_type == "VOICE_STATE_UPDATE" and isinstance(data, dict):
                        if str(data.get("guild_id") or "") == guild_id:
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
                        if str(data.get("guild_id") or "") == guild_id:
                            _extract_members(data, members_map)

                    elif event_type == "GUILD_SYNC" and isinstance(data, dict):
                        if str(data.get("id") or "") == guild_id:
                            _extract_members(data, members_map)

                    elif event_type in ("STAGE_INSTANCE_CREATE", "STAGE_INSTANCE_UPDATE") and isinstance(data, dict):
                        if str(data.get("channel_id") or "") == stage_channel_id and data.get("topic"):
                            if f"({data.get('topic')})" not in channel_name:
                                channel_name = f"{channel_name} ({data.get('topic')})"

                    if sub_sent_at and (time.time() - sub_sent_at >= 7.5):
                        recent_activity = (last_voice_update_at > 0 and (time.time() - last_voice_update_at) < 2.2)
                        all_members_ready = all(
                            (uid in members_map and "roles" in members_map[uid])
                            for uid in voice_states_map
                        )
                        if not recent_activity and (not voice_states_map or all_members_ready or (time.time() - sub_sent_at >= 14.0)):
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
                        await asyncio.sleep(0.2)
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

            await asyncio.gather(*(_load_one(u) for u in missing_uids[:120]))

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
# API МАРШРУТЫ
# ==============================================================================

@app.post("/api/register")
async def api_register(payload: RegisterRequest, request: Request, response: Response):
    ip = get_client_ip(request)
    check_auth_guard(ip)

    username = payload.username.strip()
    password = payload.password

    if len(username) < 3 or len(username) > 32:
        record_failed_auth(ip)
        raise HTTPException(status_code=400, detail="Логин должен быть от 3 до 32 символов.")
    if len(password) < 4:
        record_failed_auth(ip)
        raise HTTPException(status_code=400, detail="Пароль должен быть не короче 4 символов.")
    if username.lower() == ADMIN_USERNAME.lower():
        record_failed_auth(ip)
        raise HTTPException(status_code=400, detail="Этот логин зарезервирован.")

    data = init_storage()
    if any(u.get("username", "").lower() == username.lower() for u in data["users"]):
        record_failed_auth(ip)
        raise HTTPException(status_code=400, detail="Пользователь с таким логином уже зарегистрирован.")

    new_user = {
        "id": secrets.token_hex(6),
        "username": username,
        "password_hash": hash_password(password),
        "role": "user",
        "created_at": int(time.time())
    }
    data["users"].append(new_user)
    get_user_profiles(data, username)
    save_storage(data)

    _issue_session(response, username=username, role="user", ip=ip)
    return {"status": "ok", "username": username, "role": "user"}


@app.post("/api/login")
async def api_login(payload: LoginRequest, request: Request, response: Response):
    ip = get_client_ip(request)
    check_auth_guard(ip)

    username = payload.username.strip()
    password = payload.password

    if username == ADMIN_USERNAME and password == ADMIN_PASSWORD:
        _issue_session(response, username=ADMIN_USERNAME, role="admin", ip=ip)
        return {"status": "ok", "username": ADMIN_USERNAME, "role": "admin"}

    data = init_storage()
    for u in data["users"]:
        if u.get("username", "").lower() == username.lower():
            if verify_password(password, u.get("password_hash", "")):
                actual_username = u["username"]
                _issue_session(response, username=actual_username, role=u.get("role", "user"), ip=ip)
                return {"status": "ok", "username": actual_username, "role": u.get("role", "user")}
            break

    record_failed_auth(ip)
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Неверный логин или пароль.")


@app.post("/api/logout")
async def api_logout(response: Response, session_token: Optional[str] = Cookie(default=None, alias=SESSION_COOKIE_NAME)):
    if session_token and session_token in ACTIVE_SESSIONS:
        del ACTIVE_SESSIONS[session_token]
    response.delete_cookie(SESSION_COOKIE_NAME)
    return {"status": "ok"}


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
            masked = f"{raw_tok[:12]}...{raw_tok[-6:]}" if len(raw_tok) > 20 else "***"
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

    return {
        "current_user": {"username": username, "role": sess["role"]},
        "slots": slots,
        "accounts": admin_accounts,
        "profiles": my_profiles,
        "whitelist": data["whitelist"],
        "blacklist": data["blacklist"]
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

    users_list = []
    for u in data.get("users", []):
        uname = u.get("username", "")
        users_list.append({
            "id": u.get("id", ""),
            "username": uname,
            "role": u.get("role", "user"),
            "created_at": u.get("created_at", 0),
            "profiles_count": len(up_map.get(uname, [])) if isinstance(up_map.get(uname), list) else 0
        })

    return {
        "registered_users_count": len(users_list),
        "users": users_list,
        "active_sessions_count": len(active_sessions),
        "tokens_total": len(accounts),
        "tokens_valid": valid_tokens,
        "tokens_invalid": invalid_tokens,
        "profiles_count": total_profiles,
        "whitelist_count": len(data.get("whitelist", [])),
        "blacklist_count": len(data.get("blacklist", [])),
        "parses_total": data.get("parses_total", 0),
        "blocked_ips_count": sum(1 for exp in BLOCKED_IPS.values() if exp > now)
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
    clean_token = payload.token.strip()
    if not clean_token:
        raise HTTPException(status_code=400, detail="Токен не может быть пустым.")

    check_res = await check_discord_token(clean_token)
    if not check_res["valid"]:
        raise HTTPException(status_code=400, detail=check_res["error"])

    data = init_storage()
    if any(a["token"] == clean_token for a in data["accounts"]):
        raise HTTPException(status_code=400, detail="Этот токен уже добавлен.")

    new_acc = {
        "id": secrets.token_hex(6),
        "token": clean_token,
        "label": payload.label.strip() or check_res["username"],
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
    for acc in data["accounts"]:
        if acc["id"] == account_id:
            res = await check_discord_token(acc["token"])
            acc["status"] = "valid" if res["valid"] else "invalid"
            if res["valid"]:
                acc["username"] = res["username"]
                acc["user_id"] = res["user_id"]
            save_storage(data)
            return {"status": "ok", **res}
    raise HTTPException(status_code=404, detail="Аккаунт не найден.")


@app.delete("/api/accounts/{account_id}")
async def api_delete_account(account_id: str, _: Dict[str, Any] = Depends(require_admin)):
    data = init_storage()
    data["accounts"] = [a for a in data["accounts"] if a["id"] != account_id]
    save_storage(data)
    return {"status": "ok"}


@app.post("/api/profiles")
async def api_add_profile(payload: ProfileCreateRequest, sess: Dict[str, Any] = Depends(verify_session)):
    name = payload.name.strip()
    channel_id = payload.channel_id.strip()
    role_id = payload.role_id.strip()
    if not name or not channel_id.isdigit() or not role_id.isdigit():
        raise HTTPException(status_code=400, detail="Укажите название и числовые ID трибуны и роли.")

    data = init_storage()
    my_profiles = get_user_profiles(data, sess["username"])
    my_profiles.append({
        "id": secrets.token_hex(6),
        "name": name,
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
    uid = payload.user_id.strip()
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
        save_storage(data)
        return {"status": "ok", "result": result}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Ошибка парсинга: {str(e)}")


# ==============================================================================
# ФРОНТЕНД
# ==============================================================================

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Parser</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600;700;800&family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css">
    <style>
        :root {
            --bg-void: #020305;
            --bg-card: rgba(7, 9, 15, 0.90);
            --border-dark: rgba(255, 255, 255, 0.06);
            --border-bright: rgba(139, 92, 246, 0.38);
            --primary: #7c3aed;
            --primary-light: #a78bfa;
            --accent-cyan: #06b6d4;
            --accent-emerald: #10b981;
            --accent-rose: #f43f5e;
            --accent-amber: #f59e0b;
            --text-main: #f1f5f9;
            --text-muted: #64748b;
            --font-sans: 'Plus Jakarta Sans', sans-serif;
            --font-mono: 'JetBrains Mono', monospace;
        }

        * { box-sizing: border-box; margin: 0; padding: 0; }

        body {
            font-family: var(--font-sans);
            background-color: var(--bg-void);
            color: var(--text-main);
            min-height: 100vh;
            overflow-x: hidden;
            position: relative;
        }

        .bg-obsidian {
            position: fixed; inset: 0; z-index: -4;
            background:
                radial-gradient(circle at 14% 20%, rgba(124, 58, 237, 0.13), transparent 38%),
                radial-gradient(circle at 86% 78%, rgba(6, 182, 212, 0.10), transparent 40%),
                radial-gradient(circle at 52% 50%, rgba(16, 185, 129, 0.04), transparent 50%),
                linear-gradient(180deg, #020305 0%, #040509 55%, #020204 100%);
            animation: obsidianBreath 15s ease-in-out infinite alternate;
        }

        .bg-grid {
            position: fixed; inset: 0; z-index: -3;
            background-size: 44px 44px;
            background-image:
                linear-gradient(to right, rgba(255, 255, 255, 0.024) 1px, transparent 1px),
                linear-gradient(to bottom, rgba(255, 255, 255, 0.024) 1px, transparent 1px);
            mask-image: radial-gradient(ellipse at center, black 32%, transparent 86%);
            -webkit-mask-image: radial-gradient(ellipse at center, black 32%, transparent 86%);
            animation: gridSlide 24s linear infinite;
        }

        .scan-beam {
            position: fixed; inset: 0; z-index: -2; pointer-events: none;
            height: 20vh;
            background: linear-gradient(to bottom, transparent 0%, rgba(139, 92, 246, 0.04) 50%, transparent 100%);
            animation: beamSweep 8.5s cubic-bezier(0.4, 0, 0.2, 1) infinite;
        }

        .dark-orb {
            position: fixed; border-radius: 50%; filter: blur(115px);
            z-index: -3; opacity: 0.32; pointer-events: none;
        }
        .orb-a { width: 360px; height: 360px; background: #4c1d95; top: -110px; left: -90px; animation: driftA 18s ease-in-out infinite alternate; }
        .orb-b { width: 320px; height: 320px; background: #164e63; bottom: -100px; right: -80px; animation: driftB 21s ease-in-out infinite alternate; }

        @keyframes obsidianBreath {
            0% { filter: hue-rotate(0deg) brightness(0.95); }
            100% { filter: hue-rotate(14deg) brightness(1.05); }
        }
        @keyframes gridSlide { 0% { background-position: 0 0; } 100% { background-position: 44px 44px; } }
        @keyframes beamSweep { 0% { transform: translateY(-22vh); } 100% { transform: translateY(118vh); } }
        @keyframes driftA { 0% { transform: translate(0, 0) scale(1); } 100% { transform: translate(75px, 50px) scale(1.12); } }
        @keyframes driftB { 0% { transform: translate(0, 0) scale(1); } 100% { transform: translate(-70px, -50px) scale(1.14); } }

        i.fa-solid, i.fa-regular, i.fa-brands {
            display: inline-block;
            transition: transform 0.34s cubic-bezier(0.34, 1.56, 0.64, 1), color 0.25s ease, filter 0.25s ease;
        }

        .btn:hover:not(:disabled) i,
        .tab-btn:hover i,
        .auth-mode-btn:hover i,
        .row-card:hover i,
        .head-row:hover h2 i,
        .stat-item:hover i,
        .chip:hover i,
        .logo-box:hover i {
            transform: scale(1.24) rotate(-8deg);
            filter: drop-shadow(0 0 8px rgba(167, 139, 250, 0.55));
        }

        .btn-emerald:hover:not(:disabled) i {
            transform: scale(1.26) rotate(8deg);
            filter: drop-shadow(0 0 8px rgba(52, 211, 153, 0.65));
        }

        .btn-danger:hover:not(:disabled) i,
        .chip button:hover i {
            transform: scale(1.28) rotate(12deg);
            color: #fda4af;
        }

        .tab-btn.active i {
            color: var(--primary-light);
            filter: drop-shadow(0 0 8px rgba(167, 139, 250, 0.6));
        }

        .black-card {
            position: relative;
            background: var(--bg-card);
            backdrop-filter: blur(22px);
            -webkit-backdrop-filter: blur(22px);
            border: 1px solid var(--border-dark);
            border-radius: 20px;
            box-shadow: 0 24px 60px rgba(0, 0, 0, 0.86), inset 0 1px 0 rgba(255, 255, 255, 0.04);
            transition: transform 0.36s cubic-bezier(0.22, 1, 0.36, 1), border-color 0.32s ease, box-shadow 0.36s ease;
        }
        .black-card:hover {
            transform: translateY(-4px);
            border-color: var(--border-bright);
            box-shadow: 0 30px 72px rgba(0, 0, 0, 0.94), 0 0 32px rgba(124, 58, 237, 0.16);
        }

        .glow-border::before {
            content: '';
            position: absolute; inset: -1px; border-radius: 21px; padding: 1px;
            background: linear-gradient(125deg, rgba(124,58,237,0.52), rgba(6,182,212,0.32), rgba(16,185,129,0.28), rgba(124,58,237,0.52));
            background-size: 320% 320%;
            -webkit-mask: linear-gradient(#fff 0 0) content-box, linear-gradient(#fff 0 0);
            -webkit-mask-composite: xor;
            mask-composite: exclude;
            pointer-events: none;
            animation: borderCycle 6.5s linear infinite;
            opacity: 0.6;
            transition: opacity 0.32s ease;
        }
        .glow-border:hover::before { opacity: 1; }
        @keyframes borderCycle { 0% { background-position: 0% 50%; } 100% { background-position: 320% 50%; } }

        .btn {
            position: relative; display: inline-flex; align-items: center; justify-content: center;
            gap: 9px; padding: 12px 20px; font-family: var(--font-sans); font-size: 0.9rem;
            font-weight: 700; border-radius: 12px; border: none; cursor: pointer;
            overflow: hidden; transition: all 0.26s cubic-bezier(0.22, 1, 0.36, 1); user-select: none;
        }
        .btn:hover:not(:disabled) { transform: translateY(-2.5px) scale(1.018); }
        .btn:active:not(:disabled) { transform: scale(0.95); }

        .btn::after {
            content: ''; position: absolute; top: 0; left: -125%; width: 65%; height: 100%;
            background: linear-gradient(90deg, transparent, rgba(255, 255, 255, 0.24), transparent);
            transform: skewX(-22deg); transition: left 0.58s cubic-bezier(0.22, 1, 0.36, 1);
        }
        .btn:hover::after { left: 165%; }

        .btn-primary {
            background: linear-gradient(135deg, #5b21b6 0%, #4338ca 55%, #0e7490 100%);
            background-size: 220% 220%; color: #fff;
            box-shadow: 0 8px 24px rgba(76, 29, 149, 0.48);
            animation: gradShift 5.5s ease infinite;
        }
        .btn-primary:hover:not(:disabled) { box-shadow: 0 14px 32px rgba(109, 40, 217, 0.68); }

        .btn-emerald {
            background: linear-gradient(135deg, #059669 0%, #047857 60%, #0e7490 100%);
            background-size: 220% 220%; color: #fff;
            box-shadow: 0 8px 24px rgba(5, 150, 105, 0.4);
            animation: gradShift 5.5s ease infinite;
        }
        .btn-emerald:hover:not(:disabled) { box-shadow: 0 14px 32px rgba(16, 185, 129, 0.6); }

        .btn-outline {
            background: rgba(255, 255, 255, 0.03); color: #cbd5e1;
            border: 1px solid rgba(255, 255, 255, 0.11);
        }
        .btn-outline:hover:not(:disabled) {
            background: rgba(124, 58, 237, 0.18); border-color: var(--primary-light); color: #fff;
        }

        .btn-danger {
            background: rgba(244, 63, 94, 0.12); color: #fda4af;
            border: 1px solid rgba(244, 63, 94, 0.28); padding: 8px 12px; font-size: 0.84rem;
        }
        .btn-danger:hover:not(:disabled) { background: rgba(244, 63, 94, 0.26); color: #fff; }
        .btn:disabled { opacity: 0.55; cursor: not-allowed; }

        @keyframes gradShift { 0% { background-position: 0% 50%; } 50% { background-position: 100% 50%; } 100% { background-position: 0% 50%; } }

        .input-group { display: flex; flex-direction: column; gap: 7px; margin-bottom: 15px; }
        .input-group label { font-size: 0.83rem; font-weight: 700; color: var(--text-muted); }

        .input-field, .select-field {
            width: 100%; padding: 12px 15px; background: #030407;
            border: 1px solid rgba(255, 255, 255, 0.08); border-radius: 12px;
            color: var(--text-main); font-family: var(--font-sans); font-size: 0.92rem;
            outline: none; transition: border-color 0.25s ease, box-shadow 0.25s ease;
        }
        .input-field.mono { font-family: var(--font-mono); font-size: 0.86rem; }
        .input-field:focus, .select-field:focus {
            border-color: var(--primary-light);
            box-shadow: 0 0 0 3px rgba(124, 58, 237, 0.24);
        }

        .auth-wrapper { min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 24px; }
        .auth-box { width: 100%; max-width: 430px; padding: 36px 32px; animation: panelEnter 0.55s cubic-bezier(0.22, 1, 0.36, 1); }

        .auth-switch {
            display: grid; grid-template-columns: 1fr 1fr; gap: 6px;
            background: #030407; padding: 5px; border-radius: 12px;
            border: 1px solid var(--border-dark); margin-bottom: 22px;
        }
        .auth-mode-btn {
            padding: 10px; border-radius: 9px; border: none; background: transparent;
            color: var(--text-muted); font-weight: 700; font-size: 0.88rem; cursor: pointer;
            transition: all 0.24s ease; display: flex; align-items: center; justify-content: center; gap: 8px;
        }
        .auth-mode-btn.active {
            background: linear-gradient(135deg, rgba(124, 58, 237, 0.4), rgba(6, 182, 212, 0.22));
            color: #fff;
        }

        .pill-live {
            display: inline-flex; align-items: center; gap: 8px; padding: 6px 12px;
            border-radius: 999px; background: rgba(255, 255, 255, 0.03);
            border: 1px solid rgba(255, 255, 255, 0.08); color: #94a3b8;
            font-size: 0.76rem; font-weight: 700; margin-bottom: 16px;
        }
        .dot-live {
            width: 7px; height: 7px; border-radius: 50%; background: var(--accent-emerald);
            animation: livePulse 1.7s infinite;
        }
        @keyframes livePulse {
            0% { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.75); }
            70% { box-shadow: 0 0 0 8px rgba(16, 185, 129, 0); }
            100% { box-shadow: 0 0 0 0 rgba(16, 185, 129, 0); }
        }
        @keyframes panelEnter { from { opacity: 0; transform: translateY(18px) scale(0.985); } to { opacity: 1; transform: translateY(0) scale(1); } }

        .dashboard { max-width: 1340px; margin: 0 auto; padding: 26px 22px 64px; display: none; }
        .topbar {
            display: flex; align-items: center; justify-content: space-between;
            flex-wrap: wrap; gap: 16px; padding: 18px 24px; margin-bottom: 22px;
            animation: panelEnter 0.45s ease;
        }
        .topbar-left { display: flex; align-items: center; gap: 14px; }
        .logo-box {
            width: 44px; height: 44px; border-radius: 12px;
            background: #0b0e17; border: 1px solid rgba(139, 92, 246, 0.42);
            display: flex; align-items: center; justify-content: center; font-size: 1.2rem; color: var(--primary-light);
            animation: gentleFloat 3.4s ease-in-out infinite alternate;
            transition: border-color 0.25s ease, box-shadow 0.25s ease;
        }
        .logo-box:hover { border-color: var(--accent-cyan); box-shadow: 0 0 20px rgba(6, 182, 212, 0.3); }
        @keyframes gentleFloat { 0% { transform: translateY(0); } 100% { transform: translateY(-4px); } }

        .nav-tabs { display: flex; gap: 9px; flex-wrap: wrap; margin-bottom: 22px; }
        .tab-btn {
            padding: 10px 18px; border-radius: 12px; background: var(--bg-card);
            border: 1px solid var(--border-dark); color: var(--text-muted); font-weight: 700;
            font-size: 0.88rem; cursor: pointer; display: inline-flex; align-items: center; gap: 8px;
            transition: all 0.24s cubic-bezier(0.22, 1, 0.36, 1);
        }
        .tab-btn:hover { color: var(--text-main); border-color: rgba(255, 255, 255, 0.16); transform: translateY(-2px); }
        .tab-btn.active {
            background: rgba(124, 58, 237, 0.22); border-color: var(--primary-light); color: #fff;
            box-shadow: 0 0 22px rgba(124, 58, 237, 0.22);
        }

        .tab-section { display: none; }
        .tab-section.active { display: block; animation: panelEnter 0.34s ease; }

        .grid-2 { display: grid; grid-template-columns: repeat(2, 1fr); gap: 22px; }
        .grid-3 { display: grid; grid-template-columns: repeat(3, 1fr); gap: 18px; }
        .grid-parser { display: grid; grid-template-columns: 390px 1fr; gap: 22px; }
        @media (max-width: 1020px) { .grid-2, .grid-3, .grid-parser { grid-template-columns: 1fr; } }

        .pad { padding: 24px; }
        .head-row {
            display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 10px;
            margin-bottom: 18px; padding-bottom: 13px; border-bottom: 1px solid var(--border-dark);
        }
        .head-row h2 { font-size: 1.08rem; font-weight: 800; display: flex; align-items: center; gap: 9px; }

        .list-box { display: flex; flex-direction: column; gap: 10px; max-height: 430px; overflow-y: auto; }
        .row-card {
            display: flex; align-items: center; justify-content: space-between; gap: 12px;
            padding: 13px 15px; border-radius: 13px; background: #030407;
            border: 1px solid var(--border-dark); transition: all 0.24s cubic-bezier(0.22, 1, 0.36, 1);
            animation: panelEnter 0.28s ease;
        }
        .row-card:hover { border-color: rgba(139, 92, 246, 0.38); transform: translateX(4px); }

        .badge { padding: 4px 9px; border-radius: 7px; font-size: 0.73rem; font-weight: 800; font-family: var(--font-mono); }
        .b-on { background: rgba(16, 185, 129, 0.14); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.3); }
        .b-off { background: rgba(244, 63, 94, 0.14); color: #fb7185; border: 1px solid rgba(244, 63, 94, 0.3); }
        .b-role { background: rgba(124, 58, 237, 0.18); color: #c4b5fd; border: 1px solid rgba(124, 58, 237, 0.35); }

        .chips { display: flex; flex-wrap: wrap; gap: 9px; margin-top: 14px; }
        .chip {
            display: inline-flex; align-items: center; gap: 9px; padding: 7px 13px;
            border-radius: 10px; font-family: var(--font-mono); font-size: 0.84rem;
            background: #030407; border: 1px solid var(--border-dark);
            transition: transform 0.22s ease, border-color 0.22s ease; animation: panelEnter 0.22s ease;
        }
        .chip:hover { transform: translateY(-2px); }
        .chip.wl { border-color: rgba(16, 185, 129, 0.35); color: #6ee7b7; }
        .chip.bl { border-color: rgba(244, 63, 94, 0.35); color: #fda4af; }
        .chip button { background: none; border: none; color: inherit; cursor: pointer; }

        .stats-4 { display: grid; grid-template-columns: repeat(4, 1fr); gap: 11px; margin-bottom: 16px; }
        @media (max-width: 640px) { .stats-4 { grid-template-columns: repeat(2, 1fr); } }
        .stat-item {
            background: #030407; border: 1px solid var(--border-dark);
            border-radius: 13px; padding: 12px; text-align: center;
            transition: transform 0.24s ease, border-color 0.24s ease;
        }
        .stat-item:hover { transform: translateY(-3px); border-color: rgba(139, 92, 246, 0.35); }
        .stat-n { font-size: 1.4rem; font-weight: 800; font-family: var(--font-mono); color: var(--primary-light); transition: transform 0.25s ease; }
        .stat-n.pop { transform: scale(1.24); color: #fff; }
        .stat-t { font-size: 0.74rem; color: var(--text-muted); margin-top: 3px; font-weight: 600; }

        .out-area {
            width: 100%; min-height: 330px; background: #010203;
            border: 1px solid rgba(255, 255, 255, 0.08); border-radius: 14px;
            padding: 16px; color: #e2e8f0; font-family: var(--font-mono);
            font-size: 0.88rem; line-height: 1.68; resize: vertical; outline: none;
            transition: border-color 0.25s ease, box-shadow 0.25s ease;
        }
        .out-area:focus { border-color: var(--primary-light); box-shadow: 0 0 20px rgba(124, 58, 237, 0.16); }

        .toast-wrap { position: fixed; bottom: 22px; right: 22px; z-index: 9999; display: flex; flex-direction: column; gap: 9px; }
        .toast {
            padding: 13px 18px; border-radius: 12px; background: #07090f;
            border: 1px solid rgba(255, 255, 255, 0.1); color: #fff; font-size: 0.88rem;
            display: flex; align-items: center; gap: 10px; box-shadow: 0 14px 36px rgba(0, 0, 0, 0.8);
            animation: panelEnter 0.28s ease;
        }
        .toast.ok { border-left: 4px solid var(--accent-emerald); }
        .toast.err { border-left: 4px solid var(--accent-rose); }
    </style>
</head>
<body>
    <div class="bg-obsidian"></div>
    <div class="bg-grid"></div>
    <div class="scan-beam"></div>
    <div class="dark-orb orb-a"></div>
    <div class="dark-orb orb-b"></div>

    <div id="authView" class="auth-wrapper" style="display: none;">
        <div class="black-card glow-border auth-box">
            <div class="pill-live"><span class="dot-live"></span><span>PARSER</span></div>

            <div class="auth-switch">
                <button type="button" id="modeLoginBtn" class="auth-mode-btn active" onclick="setAuthMode('login')">
                    <i class="fa-solid fa-right-to-bracket"></i> Вход
                </button>
                <button type="button" id="modeRegisterBtn" class="auth-mode-btn" onclick="setAuthMode('register')">
                    <i class="fa-solid fa-user-plus"></i> Регистрация
                </button>
            </div>

            <form id="loginForm">
                <h1 style="font-size: 1.5rem; font-weight: 800; margin-bottom: 6px;">Вход</h1>
                <p style="color: var(--text-muted); font-size: 0.86rem; margin-bottom: 20px;">
                    Введите логин и пароль для доступа к Parser.
                </p>
                <div class="input-group">
                    <label for="loginUsername">Логин</label>
                    <input type="text" id="loginUsername" class="input-field" placeholder="Логин" required>
                </div>
                <div class="input-group">
                    <label for="loginPassword">Пароль</label>
                    <input type="password" id="loginPassword" class="input-field" placeholder="••••••••" required>
                </div>
                <button type="submit" id="loginBtn" class="btn btn-primary" style="width: 100%; padding: 13px;">
                    <i class="fa-solid fa-right-to-bracket"></i> Войти
                </button>
            </form>

            <form id="registerForm" style="display: none;">
                <h1 style="font-size: 1.5rem; font-weight: 800; margin-bottom: 6px;">Регистрация</h1>
                <p style="color: var(--text-muted); font-size: 0.86rem; margin-bottom: 20px;">
                    Создайте учётную запись пользователя в Parser.
                </p>
                <div class="input-group">
                    <label for="regUsername">Логин</label>
                    <input type="text" id="regUsername" class="input-field" placeholder="От 3 до 32 символов" required>
                </div>
                <div class="input-group">
                    <label for="regPassword">Пароль</label>
                    <input type="password" id="regPassword" class="input-field" placeholder="Минимум 4 символа" required>
                </div>
                <button type="submit" id="regBtn" class="btn btn-emerald" style="width: 100%; padding: 13px;">
                    <i class="fa-solid fa-user-check"></i> Зарегистрироваться
                </button>
            </form>
        </div>
    </div>

    <div id="dashboardView" class="dashboard">
        <header class="black-card glow-border topbar">
            <div class="topbar-left">
                <div class="logo-box"><i class="fa-solid fa-tower-broadcast"></i></div>
                <div>
                    <div style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap;">
                        <h1 style="font-size: 1.22rem; font-weight: 800;">Parser</h1>
                        <span id="userBadge" class="badge b-role">user</span>
                    </div>
                    <p style="font-size: 0.8rem; color: var(--text-muted); margin-top: 2px;">
                        Парсинг участников трибун Discord • Личные профили
                    </p>
                </div>
            </div>
            <div style="display: flex; gap: 10px;">
                <button onclick="loadState()" class="btn btn-outline"><i class="fa-solid fa-rotate"></i> Обновить</button>
                <button onclick="logout()" class="btn btn-danger" style="padding: 11px 16px;"><i class="fa-solid fa-power-off"></i> Выйти</button>
            </div>
        </header>

        <nav class="nav-tabs">
            <button class="tab-btn active" data-tab="tab-parser" onclick="switchTab('tab-parser', this)">
                <i class="fa-solid fa-play"></i> Парсинг
            </button>
            <button class="tab-btn" data-tab="tab-profiles" onclick="switchTab('tab-profiles', this)">
                <i class="fa-solid fa-sliders"></i> Мои профили (<span id="countProfiles">0</span>)
            </button>
            <button class="tab-btn" data-tab="tab-lists" onclick="switchTab('tab-lists', this)">
                <i class="fa-solid fa-filter"></i> White / Black List
            </button>
            <button id="adminTokensTab" class="tab-btn" data-tab="tab-tokens" style="display: none;" onclick="switchTab('tab-tokens', this)">
                <i class="fa-solid fa-key"></i> Токены (<span id="countTokens">0</span>)
            </button>
            <button id="adminStatsTab" class="tab-btn" data-tab="tab-stats" style="display: none;" onclick="switchTab('tab-stats', this)">
                <i class="fa-solid fa-chart-line"></i> Статистика
            </button>
        </nav>

        <section id="tab-parser" class="tab-section active">
            <div class="grid-parser">
                <div class="black-card glow-border pad">
                    <div class="head-row"><h2><i class="fa-solid fa-bolt" style="color: var(--accent-amber);"></i> Параметры</h2></div>

                    <div class="input-group">
                        <label for="selectSlot">Слот подключения</label>
                        <select id="selectSlot" class="select-field"></select>
                    </div>

                    <div class="input-group">
                        <label for="selectProfile">Ваш профиль трибуны</label>
                        <select id="selectProfile" class="select-field"></select>
                    </div>

                    <div id="profilePreview" style="background: #030407; border: 1px solid var(--border-dark); border-radius: 12px; padding: 13px; margin-bottom: 18px; font-size: 0.82rem; color: var(--text-muted); display: none;">
                        <div style="margin-bottom: 5px;"><strong style="color: #e2e8f0;">Stage ID:</strong> <span id="prevStage" style="font-family: var(--font-mono); color: var(--accent-cyan);"></span></div>
                        <div><strong style="color: #e2e8f0;">Role ID:</strong> <span id="prevRole" style="font-family: var(--font-mono); color: var(--primary-light);"></span></div>
                    </div>

                    <button id="runParseBtn" onclick="runParser()" class="btn btn-emerald" style="width: 100%; padding: 14px;">
                        <i class="fa-solid fa-radar"></i> Запустить парсинг
                    </button>
                </div>

                <div class="black-card glow-border pad">
                    <div class="head-row">
                        <h2><i class="fa-solid fa-list-check" style="color: var(--accent-emerald);"></i> Вывод</h2>
                        <div style="display: flex; gap: 9px;">
                            <button onclick="copyOut()" class="btn btn-outline" style="padding: 8px 13px; font-size: 0.82rem;"><i class="fa-regular fa-copy"></i> Копировать</button>
                            <button onclick="saveTxt()" class="btn btn-primary" style="padding: 8px 13px; font-size: 0.82rem;"><i class="fa-solid fa-download"></i> .txt</button>
                        </div>
                    </div>

                    <div id="metaLine" style="margin-bottom: 12px; font-size: 0.84rem; color: var(--accent-cyan); display: none;"></div>

                    <div class="stats-4">
                        <div class="stat-item"><div class="stat-n" id="stTotal">0</div><div class="stat-t">На трибуне</div></div>
                        <div class="stat-item"><div class="stat-n" id="stRole" style="color: #a78bfa;">0</div><div class="stat-t">С ролью</div></div>
                        <div class="stat-item"><div class="stat-n" id="stWL" style="color: #34d399;">0</div><div class="stat-t">White List</div></div>
                        <div class="stat-item"><div class="stat-n" id="stHand" style="color: #fbbf24;">0</div><div class="stat-t">Подняли руку</div></div>
                    </div>

                    <textarea id="parseOut" class="out-area" readonly placeholder="Результат парсинга появится здесь..."></textarea>
                </div>
            </div>
        </section>

        <section id="tab-profiles" class="tab-section">
            <div class="grid-2">
                <div class="black-card glow-border pad">
                    <div class="head-row"><h2><i class="fa-solid fa-folder-plus" style="color: var(--primary-light);"></i> Создать личный профиль</h2></div>
                    <form id="profileForm">
                        <div class="input-group">
                            <label for="profName">Название профиля</label>
                            <input type="text" id="profName" class="input-field" placeholder="Название профиля" required>
                        </div>
                        <div class="input-group">
                            <label for="profChannel">ID трибуны (Stage Channel ID)</label>
                            <input type="text" id="profChannel" class="input-field mono" placeholder="ID канала трибуны" required>
                        </div>
                        <div class="input-group">
                            <label for="profRole">ID роли (Role ID)</label>
                            <input type="text" id="profRole" class="input-field mono" placeholder="ID целевой роли" required>
                        </div>
                        <button type="submit" class="btn btn-primary" style="width: 100%;"><i class="fa-solid fa-plus"></i> Сохранить в мой профиль</button>
                    </form>
                </div>
                <div class="black-card glow-border pad">
                    <div class="head-row"><h2><i class="fa-solid fa-layer-group" style="color: var(--accent-cyan);"></i> Ваши профили</h2></div>
                    <div id="profilesList" class="list-box"></div>
                </div>
            </div>
        </section>

        <section id="tab-lists" class="tab-section">
            <div class="grid-2">
                <div class="black-card glow-border pad">
                    <div class="head-row"><h2><i class="fa-solid fa-user-check" style="color: var(--accent-emerald);"></i> White List</h2></div>
                    <div style="display: flex; gap: 9px;">
                        <input type="text" id="wlInput" class="input-field mono" placeholder="ID пользователя">
                        <button onclick="addListId('whitelist')" class="btn btn-emerald"><i class="fa-solid fa-plus"></i> Добавить</button>
                    </div>
                    <div id="wlChips" class="chips"></div>
                </div>
                <div class="black-card glow-border pad">
                    <div class="head-row"><h2><i class="fa-solid fa-user-slash" style="color: var(--accent-rose);"></i> Black List</h2></div>
                    <div style="display: flex; gap: 9px;">
                        <input type="text" id="blInput" class="input-field mono" placeholder="ID пользователя">
                        <button onclick="addListId('blacklist')" class="btn btn-danger" style="padding: 12px 16px;"><i class="fa-solid fa-ban"></i> Добавить</button>
                    </div>
                    <div id="blChips" class="chips"></div>
                </div>
            </div>
        </section>

        <section id="tab-tokens" class="tab-section">
            <div class="grid-2">
                <div class="black-card glow-border pad">
                    <div class="head-row"><h2><i class="fa-solid fa-key" style="color: var(--accent-amber);"></i> Добавить токен</h2></div>
                    <form id="tokenForm">
                        <div class="input-group">
                            <label for="tokLabel">Метка (необязательно)</label>
                            <input type="text" id="tokLabel" class="input-field" placeholder="Метка слота">
                        </div>
                        <div class="input-group">
                            <label for="tokValue">Токен аккаунта Discord</label>
                            <input type="password" id="tokValue" class="input-field mono" placeholder="Токен" required>
                        </div>
                        <button type="submit" id="addTokBtn" class="btn btn-primary" style="width: 100%;"><i class="fa-solid fa-shield-check"></i> Проверить и добавить</button>
                    </form>
                </div>
                <div class="black-card glow-border pad">
                    <div class="head-row">
                        <h2><i class="fa-solid fa-server" style="color: var(--accent-emerald);"></i> Список токенов</h2>
                        <button onclick="verifyAllTokens()" class="btn btn-outline" style="padding: 7px 12px; font-size: 0.8rem;"><i class="fa-solid fa-check-double"></i> Проверить все</button>
                    </div>
                    <div id="tokensList" class="list-box"></div>
                </div>
            </div>
        </section>

        <section id="tab-stats" class="tab-section">
            <div class="grid-3" style="margin-bottom: 20px;">
                <div class="black-card glow-border pad" style="text-align: center;">
                    <div style="font-size: 0.78rem; color: var(--text-muted); font-weight: 700;">ЗАРЕГИСТРИРОВАНО ПОЛЬЗОВАТЕЛЕЙ</div>
                    <div id="statUsersCount" style="font-size: 2rem; font-weight: 800; font-family: var(--font-mono); color: var(--primary-light); margin-top: 6px;">0</div>
                </div>
                <div class="black-card glow-border pad" style="text-align: center;">
                    <div style="font-size: 0.78rem; color: var(--text-muted); font-weight: 700;">РАБОЧИЕ ТОКЕНЫ (VALID)</div>
                    <div id="statTokensValid" style="font-size: 2rem; font-weight: 800; font-family: var(--font-mono); color: var(--accent-emerald); margin-top: 6px;">0 / 0</div>
                </div>
                <div class="black-card glow-border pad" style="text-align: center;">
                    <div style="font-size: 0.78rem; color: var(--text-muted); font-weight: 700;">АКТИВНЫЕ СЕССИИ / ЗАПУСКИ</div>
                    <div id="statSessionsParses" style="font-size: 2rem; font-weight: 800; font-family: var(--font-mono); color: var(--accent-cyan); margin-top: 6px;">0 / 0</div>
                </div>
            </div>

            <div class="grid-2">
                <div class="black-card glow-border pad">
                    <div class="head-row"><h2><i class="fa-solid fa-chart-pie" style="color: var(--accent-cyan);"></i> Сводка Parser</h2></div>
                    <div id="statsSummaryBox" class="list-box"></div>
                </div>
                <div class="black-card glow-border pad">
                    <div class="head-row"><h2><i class="fa-solid fa-users" style="color: var(--primary-light);"></i> Зарегистрированные пользователи</h2></div>
                    <div id="statsUsersList" class="list-box"></div>
                </div>
            </div>
        </section>
    </div>

    <div id="toastWrap" class="toast-wrap"></div>

    <script>
        let state = { current_user: null, slots: [], accounts: [], profiles: [], whitelist: [], blacklist: [] };

        function setAuthMode(mode) {
            const isLogin = mode === 'login';
            document.getElementById('modeLoginBtn').classList.toggle('active', isLogin);
            document.getElementById('modeRegisterBtn').classList.toggle('active', !isLogin);
            document.getElementById('loginForm').style.display = isLogin ? 'block' : 'none';
            document.getElementById('registerForm').style.display = isLogin ? 'none' : 'block';
        }

        function toast(msg, type = 'ok') {
            const w = document.getElementById('toastWrap');
            const el = document.createElement('div');
            el.className = `toast ${type}`;
            el.innerHTML = `<i class="fa-solid ${type === 'ok' ? 'fa-circle-check' : 'fa-circle-exclamation'}"></i><span>${msg}</span>`;
            w.appendChild(el);
            setTimeout(() => el.remove(), 3400);
        }

        function popNum(id, val) {
            const el = document.getElementById(id);
            el.textContent = val;
            el.classList.add('pop');
            setTimeout(() => el.classList.remove('pop'), 260);
        }

        function switchTab(tabId, btn) {
            document.querySelectorAll('.tab-section').forEach(s => s.classList.remove('active'));
            document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
            document.getElementById(tabId).classList.add('active');
            btn.classList.add('active');
            if (tabId === 'tab-stats' && state.current_user?.role === 'admin') {
                loadAdminStats();
            }
        }

        async function api(url, opts = {}) {
            const r = await fetch(url, {
                headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
                ...opts
            });
            if (r.status === 401) {
                document.getElementById('dashboardView').style.display = 'none';
                document.getElementById('authView').style.display = 'flex';
                throw new Error('Требуется вход');
            }
            const rawText = await r.text();
            let data = {};
            try {
                data = rawText ? JSON.parse(rawText) : {};
            } catch (_) {
                throw new Error(`Ошибка сервера (${r.status}): ${rawText.slice(0, 120) || 'некорректный ответ'}`);
            }
            if (!r.ok) throw new Error(data.detail || `Ошибка запроса (${r.status})`);
            return data;
        }

        document.getElementById('loginForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const username = document.getElementById('loginUsername').value.trim();
            const password = document.getElementById('loginPassword').value;
            try {
                await api('/api/login', { method: 'POST', body: JSON.stringify({ username, password }) });
                document.getElementById('authView').style.display = 'none';
                document.getElementById('dashboardView').style.display = 'block';
                toast('Вход выполнен');
                await loadState();
            } catch (err) { toast(err.message, 'err'); }
        });

        document.getElementById('registerForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const username = document.getElementById('regUsername').value.trim();
            const password = document.getElementById('regPassword').value;
            try {
                await api('/api/register', { method: 'POST', body: JSON.stringify({ username, password }) });
                document.getElementById('authView').style.display = 'none';
                document.getElementById('dashboardView').style.display = 'block';
                toast('Регистрация успешна');
                await loadState();
            } catch (err) { toast(err.message, 'err'); }
        });

        async function logout() {
            await fetch('/api/logout', { method: 'POST' });
            document.getElementById('dashboardView').style.display = 'none';
            document.getElementById('authView').style.display = 'flex';
        }

        async function loadState() {
            try {
                state = await api('/api/state');
                document.getElementById('authView').style.display = 'none';
                document.getElementById('dashboardView').style.display = 'block';
                renderAll();
                if (state.current_user?.role === 'admin') {
                    await loadAdminStats();
                }
            } catch (_) {}
        }

        function renderAll() {
            const isAdmin = state.current_user?.role === 'admin';
            document.getElementById('userBadge').textContent = `${state.current_user.username} (${state.current_user.role})`;
            document.getElementById('adminTokensTab').style.display = isAdmin ? 'inline-flex' : 'none';
            document.getElementById('adminStatsTab').style.display = isAdmin ? 'inline-flex' : 'none';

            document.getElementById('countProfiles').textContent = state.profiles.length;
            document.getElementById('countTokens').textContent = state.accounts.length;

            const selSlot = document.getElementById('selectSlot');
            selSlot.innerHTML = state.slots.length
                ? state.slots.map(s => `<option value="${s.id}">Слот #${s.slot_number} — ${s.active ? 'Активен' : 'Неактивен'}</option>`).join('')
                : '<option value="">— Нет слотов —</option>';

            const selProf = document.getElementById('selectProfile');
            selProf.innerHTML = state.profiles.length
                ? state.profiles.map(p => `<option value="${p.id}">${p.name}</option>`).join('')
                : '<option value="">— У вас пока нет профилей —</option>';
            updatePreview();

            document.getElementById('profilesList').innerHTML = state.profiles.length
                ? state.profiles.map(p => `
                    <div class="row-card">
                        <div>
                            <div style="font-weight:700;">${p.name}</div>
                            <div style="font-size:0.78rem;color:var(--text-muted);font-family:var(--font-mono);">Stage: ${p.channel_id} | Role: ${p.role_id}</div>
                        </div>
                        <button onclick="delProfile('${p.id}')" class="btn btn-danger"><i class="fa-solid fa-trash"></i></button>
                    </div>`).join('')
                : '<div style="color:var(--text-muted);text-align:center;padding:18px;">У вас пока нет созданных профилей</div>';

            document.getElementById('wlChips').innerHTML = state.whitelist.map(id =>
                `<div class="chip wl"><span>${id}</span><button onclick="delListId('whitelist','${id}')"><i class="fa-solid fa-xmark"></i></button></div>`
            ).join('');

            document.getElementById('blChips').innerHTML = state.blacklist.map(id =>
                `<div class="chip bl"><span>${id}</span><button onclick="delListId('blacklist','${id}')"><i class="fa-solid fa-xmark"></i></button></div>`
            ).join('');

            if (isAdmin) {
                document.getElementById('tokensList').innerHTML = state.accounts.length
                    ? state.accounts.map(acc => `
                        <div class="row-card">
                            <div>
                                <div style="font-weight:700;">Слот #${acc.slot_number}: ${acc.label} <span class="badge ${acc.status === 'valid' ? 'b-on' : 'b-off'}">${acc.status.toUpperCase()}</span></div>
                                <div style="font-size:0.78rem;color:var(--text-muted);font-family:var(--font-mono);">${acc.username} • ${acc.masked_token}</div>
                            </div>
                            <div style="display:flex;gap:7px;">
                                <button onclick="verifyOne('${acc.id}')" class="btn btn-outline" style="padding:7px 10px;"><i class="fa-solid fa-rotate"></i></button>
                                <button onclick="delToken('${acc.id}')" class="btn btn-danger"><i class="fa-solid fa-trash"></i></button>
                            </div>
                        </div>`).join('')
                    : '<div style="color:var(--text-muted);text-align:center;padding:18px;">Токены не добавлены</div>';
            }
        }

        async function loadAdminStats() {
            try {
                const st = await api('/api/admin/stats');
                document.getElementById('statUsersCount').textContent = st.registered_users_count;
                document.getElementById('statTokensValid').textContent = `${st.tokens_valid} / ${st.tokens_total}`;
                document.getElementById('statSessionsParses').textContent = `${st.active_sessions_count} / ${st.parses_total}`;

                document.getElementById('statsSummaryBox').innerHTML = `
                    <div class="row-card"><span>Зарегистрированных пользователей</span><span class="badge b-role">${st.registered_users_count}</span></div>
                    <div class="row-card"><span>Активных сессий</span><span class="badge b-on">${st.active_sessions_count}</span></div>
                    <div class="row-card"><span>Рабочих токенов (VALID)</span><span class="badge b-on">${st.tokens_valid}</span></div>
                    <div class="row-card"><span>Нерабочих токенов (INVALID)</span><span class="badge b-off">${st.tokens_invalid}</span></div>
                    <div class="row-card"><span>Всего личных профилей у юзеров</span><span class="badge b-role">${st.profiles_count}</span></div>
                    <div class="row-card"><span>WL / BL записей</span><span class="badge b-role">${st.whitelist_count} / ${st.blacklist_count}</span></div>
                    <div class="row-card"><span>Всего выполнено парсингов</span><span class="badge b-on">${st.parses_total}</span></div>
                    <div class="row-card"><span>Временных блокировок IP</span><span class="badge ${st.blocked_ips_count ? 'b-off' : 'b-on'}">${st.blocked_ips_count}</span></div>
                `;

                document.getElementById('statsUsersList').innerHTML = st.users.length
                    ? st.users.map(u => {
                        const dt = u.created_at ? new Date(u.created_at * 1000).toLocaleString('ru-RU') : '—';
                        return `
                        <div class="row-card">
                            <div>
                                <div style="font-weight:700;">${u.username} <span class="badge b-role">${u.role}</span> <span class="badge b-on">профилей: ${u.profiles_count}</span></div>
                                <div style="font-size:0.76rem;color:var(--text-muted);font-family:var(--font-mono);">ID: ${u.id} • ${dt}</div>
                            </div>
                        </div>`;
                    }).join('')
                    : '<div style="color:var(--text-muted);text-align:center;padding:18px;">Обычных пользователей пока нет</div>';
            } catch (_) {}
        }

        document.getElementById('selectProfile').addEventListener('change', updatePreview);
        function updatePreview() {
            const p = state.profiles.find(x => x.id === document.getElementById('selectProfile').value);
            const box = document.getElementById('profilePreview');
            if (p) {
                box.style.display = 'block';
                document.getElementById('prevStage').textContent = p.channel_id;
                document.getElementById('prevRole').textContent = p.role_id;
            } else {
                box.style.display = 'none';
            }
        }

        document.getElementById('tokenForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const label = document.getElementById('tokLabel').value;
            const token = document.getElementById('tokValue').value;
            try {
                await api('/api/accounts', { method: 'POST', body: JSON.stringify({ label, token }) });
                document.getElementById('tokLabel').value = '';
                document.getElementById('tokValue').value = '';
                toast('Токен добавлен');
                await loadState();
            } catch (err) { toast(err.message, 'err'); }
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
                toast(`Проверено: рабочих ${r.valid}, нерабочих ${r.invalid}`);
                await loadState();
            } catch (err) { toast(err.message, 'err'); }
        }

        async function delToken(id) {
            await api(`/api/accounts/${id}`, { method: 'DELETE' });
            await loadState();
        }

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
                toast('Личный профиль сохранён');
                await loadState();
            } catch (err) { toast(err.message, 'err'); }
        });

        async function delProfile(id) {
            await api(`/api/profiles/${id}`, { method: 'DELETE' });
            await loadState();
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
            await api(`/api/lists/${listType}/${uid}`, { method: 'DELETE' });
            await loadState();
        }

        async function runParser() {
            const account_id = document.getElementById('selectSlot').value;
            const profile_id = document.getElementById('selectProfile').value;
            const btn = document.getElementById('runParseBtn');
            btn.disabled = true;
            btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Парсинг...';
            try {
                const res = await api('/api/parse', { method: 'POST', body: JSON.stringify({ account_id, profile_id }) });
                const d = res.result;
                popNum('stTotal', d.total_in_stage);
                popNum('stRole', d.count_role);
                popNum('stWL', d.count_whitelist);
                popNum('stHand', d.count_raised_hand);
                const meta = document.getElementById('metaLine');
                meta.style.display = 'block';
                meta.textContent = `Сервер: ${d.guild_name} | Трибуна: ${d.channel_name}`;
                document.getElementById('parseOut').value = d.formatted_text;
                toast('Готово');
            } catch (err) {
                toast(err.message, 'err');
            } finally {
                btn.disabled = false;
                btn.innerHTML = '<i class="fa-solid fa-radar"></i> Запустить парсинг';
            }
        }

        function copyOut() {
            const v = document.getElementById('parseOut').value;
            if (!v) return;
            navigator.clipboard.writeText(v);
            toast('Скопировано');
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

        loadState();
    </script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
async def index_page():
    return HTMLResponse(content=HTML_TEMPLATE)


if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port, reload=False)
