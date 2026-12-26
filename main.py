"""
================================================================================
PARSER — панель управления (Playwright версия для защиты от банов)
================================================================================
УСТАНОВКА:
pip install fastapi uvicorn aiohttp websockets pydantic playwright playwright-stealth
playwright install chromium
ЗАПУСК:
uvicorn main:app --host 0.0.0.0 --port 8000
"""
import os
import sys
import json
import time
import hashlib
import secrets
import re
from pathlib import Path
from typing import Any, Dict, List, Optional
from collections import defaultdict, deque

from fastapi import FastAPI, Request, HTTPException, status, Depends, Cookie
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel
import asyncio
import aiohttp

# --- Playwright Imports ---
from playwright.async_api import async_playwright

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

def _resolve_storage_dir() -> Path:
    if os.environ.get("VERCEL") or os.environ.get("RENDER"):
        tmp_dir = Path("/tmp")
        if tmp_dir.exists():
            return tmp_dir
    return BASE_DIR

STORAGE_DIR = _resolve_storage_dir()
DATA_FILE = STORAGE_DIR / "data.json"

# ==============================================================================
# КОНФИГУРАЦИЯ
# ==============================================================================
ADMIN_USERNAME = os.environ.get("PARSER_ADMIN_LOGIN", "eurobass")
ADMIN_PASSWORD = os.environ.get("PARSER_ADMIN_PASSWORD", "sosal")

SESSION_COOKIE_NAME = "parser_session"
SESSION_TTL_SECONDS = 86400 * 7
DISCORD_API_BASE = "https://discord.com/api/v9"

STATIC_DIR = BASE_DIR / "static"
STATIC_FILES = {
    "logo-square.png": "image/png",
    "logo.png": "image/png",
    "motion.css": "text/css",
    "interface.css": "text/css",
    "style.css": "text/css",
    "theme.js": "application/javascript",
    "icons.js": "application/javascript",
    "interface.js": "application/javascript",  # <-- ДОБАВЛЕНО
}

app = FastAPI()

# ==============================================================================
# ХРАНИЛИЩЕ ДАННЫХ
# ==============================================================================
def init_storage() -> Dict[str, Any]:
    if DATA_FILE.exists():
        try:
            with open(DATA_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict):
                    data.setdefault("users", [])
                    data.setdefault("accounts", [])
                    data.setdefault("profiles", [])
                    data.setdefault("whitelist", [])
                    data.setdefault("blacklist", [])
                    data.setdefault("history", [])
                    data.setdefault("sessions", {})
                    return data
        except Exception:
            pass
    return {
        "users": [],
        "accounts": [],
        "profiles": [],
        "whitelist": [],
        "blacklist": [],
        "history": [],
        "sessions": {},
    }

def save_storage(data: Dict[str, Any]) -> None:
    try:
        temp_file = DATA_FILE.parent / f"data_{secrets.token_hex(6)}.json.tmp"
        with open(temp_file, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(temp_file, DATA_FILE)
    except Exception:
        pass

def find_user(data: Dict[str, Any], username: str) -> Optional[Dict[str, Any]]:
    for u in data.get("users", []):
        if u.get("username") == username:
            return u
    return None

def hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 260000).hex()

# ==============================================================================
# БЕЗОПАСНЫЙ ПАРСИНГ ЧЕРЕЗ PLAYWRIGHT
# ==============================================================================
async def parse_stage_channel_playwright(
    token: str,
    stage_channel_id: str,
    target_role_id: str,
    whitelist: List[str],
    blacklist: List[str],
) -> Dict[str, Any]:
    clean_token = token.strip().strip('"').strip("'")
    if len(clean_token) < 50:
        raise ValueError("Некорректный формат токена.")

    stage_channel_id = str(stage_channel_id).strip()
    target_role_id = str(target_role_id).strip()
    whitelist_set = {str(x).strip() for x in whitelist if str(x).strip()}
    blacklist_set = {str(x).strip() for x in blacklist if str(x).strip()}

    async with async_playwright() as p:
        browser = await p.chromium.launch(
            headless=True,
            args=['--disable-blink-features=AutomationControlled', '--no-sandbox']
        )
        context = await browser.new_context(
            user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            viewport={"width": 1920, "height": 1080},
            locale="ru-RU"
        )
        await context.add_init_script("""
            Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
        """)
        page = await context.new_page()

        try:
            await page.goto("https://discord.com/login", wait_until="domcontentloaded", timeout=15000)
            await page.evaluate(f"""() => {{ localStorage.setItem('token', '"{clean_token}"'); }}""")
            await page.goto("https://discord.com/app", wait_until="networkidle", timeout=20000)
            await page.goto(f"https://discord.com/channels/@me/{stage_channel_id}", wait_until="networkidle", timeout=15000)
            
            result = await page.evaluate(f"""async () => {{
                const token = localStorage.getItem('token').replace(/"/g, '');
                const headers = {{ 'Authorization': token, 'Content-Type': 'application/json' }};
                const channelRes = await fetch('https://discord.com/api/v9/channels/{stage_channel_id}', {{ headers }});
                if (!channelRes.ok) throw new Error(`Ошибка канала: ${{channelRes.status}}`);
                const channelData = await channelRes.json();
                const guildId = channelData.guild_id;
                const vsRes = await fetch('https://discord.com/api/v9/channels/{stage_channel_id}/voice-states', {{ headers }});
                const voiceStates = vsRes.ok ? await vsRes.json() : [];
                const members = [];
                const memberMap = new Map();
                for (const vs of voiceStates) {{
                    const member = vs.member;
                    if (!member || !member.user) continue;
                    const user = member.user;
                    const roles = member.roles || [];
                    const uid = user.id;
                    if (['{ "', '".join(blacklist_set) }'].includes(uid)) continue;
                    const hasRole = '{target_role_id}' && roles.includes('{target_role_id}');
                    const inWl = ['{ "', '".join(whitelist_set) }'].includes(uid);
                    if (!hasRole && !inWl) continue;
                    const name = member.nick || user.global_name || user.username || 'Unknown';
                    const isHandRaised = vs.request_to_speak_timestamp !== null;
                    memberMap.set(uid, {{ id: uid, name, bot: user.bot || false, roles, hasRole, inWl, handRaised: isHandRaised }});
                }}
                return {{ guild_name: 'Discord Server', channel_name: channelData.name || 'Stage', members: Array.from(memberMap.values()) }};
            }}""")

            members_list = result.get("members", [])
            with_role_lines = [f"{m['name']} — <@{m['id']}>" for m in members_list if m['hasRole']]
            whitelist_lines = [f"{m['name']} — <@{m['id']}>" for m in members_list if m['inWl']]
            raised_hand_lines = [f"{m['name']} — <@{m['id']}>" for m in members_list if m['handRaised']]

            formatted_text = "\n".join([
                "1. Люди с ролью:", *(with_role_lines or ["— Нет участников"]), "",
                "2. White List:", *(whitelist_lines or ["— Нет участников"]), "",
                "3. С поднятой рукой:", *(raised_hand_lines or ["— Нет участников"]),
            ])

            return {
                "guild_name": result.get("guild_name", "Discord Server"),
                "channel_name": result.get("channel_name", "Stage Channel"),
                "total_in_stage": len(members_list),
                "count_role": len(with_role_lines),
                "count_whitelist": len(whitelist_lines),
                "count_raised_hand": len(raised_hand_lines),
                "members": [m["id"] for m in members_list],
                "formatted_text": formatted_text,
                "members_list": members_list[:500],
            }
        finally:
            await browser.close()

# ==============================================================================
# API МОДЕЛИ
# ==============================================================================
class LoginRequest(BaseModel):
    username: str
    password: str

class RegisterRequest(BaseModel):
    username: str
    password: str

class ParseRequest(BaseModel):
    token: str
    stage_channel_id: str
    target_role_id: str
    whitelist: List[str] = []
    blacklist: List[str] = []

class AccountCreateRequest(BaseModel):
    token: str
    label: Optional[str] = None

class ProfileCreateRequest(BaseModel):
    name: str
    channel_id: str
    role_id: str

# ==============================================================================
# АВТОРИЗАЦИЯ
# ==============================================================================
def get_session(request: Request, session: Optional[str] = Cookie(None)) -> Dict[str, Any]:
    if not session:
        raise HTTPException(status_code=401, detail="Не авторизован")
    data = init_storage()
    sess_data = data["sessions"].get(session)
    if not sess_data or sess_data.get("expires", 0) < time.time():
        raise HTTPException(status_code=401, detail="Сессия истекла")
    return sess_data

def require_admin(request: Request, session: Optional[str] = Cookie(None)) -> Dict[str, Any]:
    sess = get_session(request, session)
    if sess.get("username") != ADMIN_USERNAME:
        raise HTTPException(status_code=403, detail="Только для администратора")
    return sess

@app.post("/api/login")
async def api_login(payload: LoginRequest, response: Response):
    data = init_storage()
    user = find_user(data, payload.username)
    if not user:
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")
    if user.get("password_hash") != hash_password(payload.password, user.get("salt", "")):
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")
    
    session_id = secrets.token_hex(32)
    data["sessions"][session_id] = {
        "username": payload.username,
        "user_id": user.get("id"),
        "is_admin": payload.username == ADMIN_USERNAME,
        "expires": time.time() + SESSION_TTL_SECONDS,
    }
    save_storage(data)
    response.set_cookie(SESSION_COOKIE_NAME, session_id, httponly=True, max_age=SESSION_TTL_SECONDS)
    return {"status": "ok", "user": {"username": payload.username, "id": user.get("id"), "is_admin": payload.username == ADMIN_USERNAME}}

@app.post("/api/register")
async def api_register(payload: RegisterRequest):
    if not re.match(r"^[A-Za-z0-9_.\-]{3,32}$", payload.username):
        raise HTTPException(status_code=400, detail="Некорректный логин")
    if len(payload.password) < 8:
        raise HTTPException(status_code=400, detail="Пароль минимум 8 символов")
    
    data = init_storage()
    if find_user(data, payload.username):
        raise HTTPException(status_code=400, detail="Пользователь уже существует")
    
    salt = secrets.token_hex(16)
    new_user = {
        "id": secrets.token_hex(4),
        "username": payload.username,
        "password_hash": hash_password(payload.password, salt),
        "salt": salt,
        "created_at": int(time.time()),
    }
    data["users"].append(new_user)
    save_storage(data)
    return {"status": "ok", "user_id": new_user["id"]}

@app.post("/api/logout")
async def api_logout(response: Response, session: Optional[str] = Cookie(None)):
    if session:
        data = init_storage()
        data["sessions"].pop(session, None)
        save_storage(data)
    response.delete_cookie(SESSION_COOKIE_NAME)
    return {"status": "ok"}

@app.get("/api/me")
async def api_me(sess: Dict[str, Any] = Depends(get_session)):
    data = init_storage()
    user = find_user(data, sess["username"])
    return {
        "username": sess["username"],
        "id": sess.get("user_id"),
        "is_admin": sess.get("is_admin", False),
        "created_at": user.get("created_at") if user else None,
    }

# ==============================================================================
# ТОКЕНЫ И АККАУНТЫ
# ==============================================================================
@app.post("/api/accounts")
async def api_add_account(payload: AccountCreateRequest, sess: Dict[str, Any] = Depends(get_session)):
    clean_token = payload.token.strip()
    if not clean_token:
        raise HTTPException(status_code=400, detail="Токен не может быть пустым")
    
    # Проверяем токен через Playwright
    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True, args=['--disable-blink-features=AutomationControlled'])
            page = await browser.new_page()
            await page.goto("https://discord.com/login", wait_until="domcontentloaded")
            await page.evaluate(f"""() => {{ localStorage.setItem('token', '"{clean_token}"'); }}""")
            await page.goto("https://discord.com/app", wait_until="networkidle", timeout=10000)
            
            user_info = await page.evaluate("""async () => {
                const token = localStorage.getItem('token').replace(/"/g, '');
                const res = await fetch('https://discord.com/api/v9/users/@me', { headers: { 'Authorization': token } });
                if (res.ok) {
                    const data = await res.json();
                    return { valid: true, username: data.global_name || data.username, id: data.id };
                }
                return { valid: false };
            }""")
            await browser.close()
            
            if not user_info.get("valid"):
                raise HTTPException(status_code=400, detail="Недействительный токен")
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Ошибка проверки токена: {str(e)}")
    
    data = init_storage()
    token_hash = hashlib.sha256(clean_token.encode()).hexdigest()
    if any(a.get("token_hash") == token_hash for a in data["accounts"]):
        raise HTTPException(status_code=400, detail="Этот токен уже добавлен")
    
    new_acc = {
        "id": secrets.token_hex(6),
        "token": clean_token,
        "token_hash": token_hash,
        "label": payload.label or user_info.get("username", "Unknown"),
        "username": user_info.get("username"),
        "user_id": user_info.get("id"),
        "status": "valid",
        "added_at": int(time.time()),
        "added_by": sess["username"],
    }
    data["accounts"].append(new_acc)
    save_storage(data)
    return {"status": "ok", "account_id": new_acc["id"]}

@app.get("/api/accounts")
async def api_get_accounts(sess: Dict[str, Any] = Depends(get_session)):
    data = init_storage()
    return {"accounts": data["accounts"]}

@app.delete("/api/accounts/{account_id}")
async def api_delete_account(account_id: str, sess: Dict[str, Any] = Depends(get_session)):
    data = init_storage()
    data["accounts"] = [a for a in data["accounts"] if a.get("id") != account_id]
    save_storage(data)
    return {"status": "ok"}

# ==============================================================================
# ПРОФИЛИ ТРИБУН
# ==============================================================================
@app.post("/api/profiles")
async def api_add_profile(payload: ProfileCreateRequest, sess: Dict[str, Any] = Depends(get_session)):
    data = init_storage()
    new_profile = {
        "id": secrets.token_hex(6),
        "name": payload.name,
        "channel_id": payload.channel_id,
        "role_id": payload.role_id,
        "created_at": int(time.time()),
        "created_by": sess["username"],
    }
    data["profiles"].append(new_profile)
    save_storage(data)
    return {"status": "ok", "profile_id": new_profile["id"]}

@app.get("/api/profiles")
async def api_get_profiles(sess: Dict[str, Any] = Depends(get_session)):
    data = init_storage()
    return {"profiles": data["profiles"]}

@app.delete("/api/profiles/{profile_id}")
async def api_delete_profile(profile_id: str, sess: Dict[str, Any] = Depends(get_session)):
    data = init_storage()
    data["profiles"] = [p for p in data["profiles"] if p.get("id") != profile_id]
    save_storage(data)
    return {"status": "ok"}

# ==============================================================================
# СПИСКИ (WHITELIST/BLACKLIST)
# ==============================================================================
@app.get("/api/lists")
async def api_get_lists(sess: Dict[str, Any] = Depends(get_session)):
    data = init_storage()
    return {"whitelist": data["whitelist"], "blacklist": data["blacklist"]}

@app.post("/api/lists/{list_type}")
async def api_add_to_list(list_type: str, payload: Dict[str, str], sess: Dict[str, Any] = Depends(get_session)):
    if list_type not in ("whitelist", "blacklist"):
        raise HTTPException(status_code=400, detail="Некорректный тип списка")
    
    user_id = payload.get("user_id", "").strip()
    if not user_id:
        raise HTTPException(status_code=400, detail="ID пользователя не может быть пустым")
    
    data = init_storage()
    if user_id not in data[list_type]:
        data[list_type].append(user_id)
        save_storage(data)
    return {"status": "ok"}

@app.delete("/api/lists/{list_type}/{user_id}")
async def api_remove_from_list(list_type: str, user_id: str, sess: Dict[str, Any] = Depends(get_session)):
    if list_type not in ("whitelist", "blacklist"):
        raise HTTPException(status_code=400, detail="Некорректный тип списка")
    
    data = init_storage()
    if user_id in data[list_type]:
        data[list_type].remove(user_id)
        save_storage(data)
    return {"status": "ok"}

# ==============================================================================
# ПАРСИНГ
# ==============================================================================
@app.post("/api/parse")
async def api_parse(payload: ParseRequest, sess: Dict[str, Any] = Depends(get_session)):
    data = init_storage()
    try:
        result = await parse_stage_channel_playwright(
            token=payload.token,
            stage_channel_id=payload.stage_channel_id,
            target_role_id=payload.target_role_id,
            whitelist=payload.whitelist or data["whitelist"],
            blacklist=payload.blacklist or data["blacklist"],
        )
        
        # Сохраняем в историю
        history_entry = {
            "id": secrets.token_hex(6),
            "timestamp": int(time.time()),
            "user": sess["username"],
            "channel_id": payload.stage_channel_id,
            "total": result["total_in_stage"],
            "with_role": result["count_role"],
            "whitelist": result["count_whitelist"],
            "raised_hand": result["count_raised_hand"],
        }
        data["history"].append(history_entry)
        if len(data["history"]) > 100:
            data["history"] = data["history"][-100:]
        save_storage(data)
        
        return {"status": "ok", "data": result}
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.get("/api/history")
async def api_get_history(sess: Dict[str, Any] = Depends(get_session)):
    data = init_storage()
    return {"history": data["history"]}

# ==============================================================================
# СТАТИКА И HTML
# ==============================================================================
@app.get("/static/{filename}")
async def static_files(filename: str):
    media = STATIC_FILES.get(filename)
    path = STATIC_DIR / filename
    if not media or not path.exists():
        raise HTTPException(status_code=404, detail="Not found")
    return FileResponse(path, media_type=media, headers={"Cache-Control": "public, max-age=300"})

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Parser — Stage Channel Toolkit</title>
<link rel="stylesheet" href="/static/style.css">
<link rel="stylesheet" href="/static/interface.css">
<link rel="stylesheet" href="/static/motion.css">
<script src="/static/icons.js"></script>
<script src="/static/theme.js"></script>
</head>
<body class="theme-dark">
<div id="authView" class="auth-layout">
    <aside class="auth-side">
        <div class="brand-large">
            <div class="logo-box"><img src="/static/logo-square.png" alt="Parser" width="48" height="48"></div>
            <h1>Parser</h1>
            <p>Stage Channel Toolkit</p>
        </div>
        <ul class="auth-feats">
            <li><i data-ico="shieldCheck"></i><span>Пароли хранятся только как PBKDF2-хэш</span></li>
            <li><i data-ico="id"></i><span>Свой ID для каждого аккаунта</span></li>
            <li><i data-ico="bolt2"></i><span>Парсинг трибуны в один клик</span></li>
        </ul>
        <div class="foot">© Parser · доступ по логину и паролю</div>
    </aside>
    <div class="auth-main">
        <div class="auth-switch" role="tablist">
            <button type="button" id="modeLoginBtn" class="auth-mode-btn active" onclick="setAuthMode('login')"><i data-ico="login"></i> Вход</button>
            <button type="button" id="modeRegisterBtn" class="auth-mode-btn" onclick="setAuthMode('register')"><i data-ico="userPlus"></i> Регистрация</button>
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
            <button type="submit" id="loginBtn" class="btn btn-primary btn-lg btn-block"><i data-ico="login"></i> Войти</button>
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
                <input type="password" id="regPassword" class="input-field" placeholder="Минимум 8 символов" autocomplete="new-password" required>
            </div>
            <button type="submit" id="regBtn" class="btn btn-primary btn-lg btn-block"><i data-ico="userPlus"></i> Зарегистрироваться</button>
        </form>
    </div>
</div>

<div id="dashboardView" class="dashboard" style="display:none;">
    <header class="topbar">
        <div class="topbar-left">
            <div class="brand">
                <div class="logo-box"><img src="/static/logo-square.png" alt="Parser" width="28" height="28"></div>
                <div><div class="brand-name">Parser</div><div class="brand-sub">Stage Channel Toolkit</div></div>
            </div>
        </div>
        <div class="topbar-right">
            <button onclick="loadState()" class="btn btn-outline btn-icon" title="Обновить"><i data-ico="refreshCw"></i></button>
            <button onclick="logout()" class="btn btn-outline btn-icon" title="Выйти"><i data-ico="logout"></i></button>
        </div>
    </header>
    <nav class="nav-tabs" id="mainNav">
        <button class="tab-btn active" data-tab="tab-parser" onclick="switchTab('tab-parser', this)"><i data-ico="radarSweep"></i> <span class="tab-txt">Парсинг</span></button>
        <button class="tab-btn" data-tab="tab-profiles" onclick="switchTab('tab-profiles', this)"><i data-ico="layers3"></i> <span class="tab-txt">Профили</span></button>
        <button class="tab-btn" data-tab="tab-lists" onclick="switchTab('tab-lists', this)"><i data-ico="scale"></i> <span class="tab-txt">Списки</span></button>
        <button class="tab-btn" data-tab="tab-tokens" onclick="switchTab('tab-tokens', this)"><i data-ico="keyRound"></i> <span class="tab-txt">Токены</span></button>
        <button class="tab-btn" data-tab="tab-history" onclick="switchTab('tab-history', this)"><i data-ico="historyClock"></i> <span class="tab-txt">История</span></button>
    </nav>
    <main class="wrap">
        <section id="tab-parser" class="tab-section active">
            <div class="page-head">
                <div><h1><i data-ico="radarSweep"></i> Парсинг трибуны</h1><p>Участники, роли, White List и поднятые руки — одним запуском.</p></div>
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
                        <button id="runParseBtn" onclick="runParser()" class="btn btn-primary btn-lg btn-block"><i data-ico="radarSweep"></i> Запустить парсинг</button>
                        <div class="parse-status" id="parseStatus" data-kind="idle" style="margin-top:12px">
                            <span class="ps-dot"></span>
                            <div><b id="psTitle">Готово к запуску</b><span id="psSub">Слот и профиль выбраны — можно стартовать</span></div>
                        </div>
                    </div>
                </div>
                <div class="black-card pad">
                    <div class="head-row">
                        <div class="card-label">Результат</div>
                        <div class="row-actions">
                            <button onclick="copyOut()" class="btn btn-outline btn-sm"><i data-ico="copy"></i> Копировать</button>
                            <button onclick="saveTxt()" class="btn btn-outline btn-sm"><i data-ico="download"></i> .txt</button>
                        </div>
                    </div>
                    <div class="stats-4" style="margin-top:16px">
                        <div class="stat-item"><div class="stat-n" id="stTotal">0</div><div class="stat-t">На трибуне</div></div>
                        <div class="stat-item"><div class="stat-n" id="stRole">0</div><div class="stat-t">С ролью</div></div>
                        <div class="stat-item"><div class="stat-n" id="stWL">0</div><div class="stat-t">White List</div></div>
                        <div class="stat-item"><div class="stat-n" id="stHand">0</div><div class="stat-t">Подняли руку</div></div>
                    </div>
                    <div class="out-wrap" style="margin-top:16px">
                        <textarea id="parseOut" class="out-area raw-out" readonly placeholder="Здесь будет результат парсинга..."></textarea>
                    </div>
                </div>
            </div>
        </section>
        <section id="tab-profiles" class="tab-section">
            <div class="page-head">
                <div><h1><i data-ico="layers3"></i> Профили трибун</h1><p>Каждая трибуна — ID канала и ID роли.</p></div>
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
                            <label for="profChannel">ID трибуны</label>
                            <input type="text" id="profChannel" class="input-field mono" placeholder="000000000000000000" required>
                        </div>
                        <div class="input-group">
                            <label for="profRole">ID роли</label>
                            <input type="text" id="profRole" class="input-field mono" placeholder="000000000000000000" required>
                        </div>
                        <button type="submit" class="btn btn-primary btn-block"><i data-ico="plus"></i> Сохранить профиль</button>
                    </form>
                </div>
                <div class="black-card pad">
                    <div class="card-label">Сохранённые трибуны</div>
                    <div id="profilesList" class="pcard-grid" style="margin-top:16px"></div>
                </div>
            </div>
        </section>
        <section id="tab-lists" class="tab-section">
            <div class="page-head">
                <div><h1><i data-ico="scale"></i> White и Black List</h1><p>Белый список — свои, чёрный — те, кого помечаем отдельно.</p></div>
            </div>
            <div class="grid-2">
                <div class="black-card pad list-card wl-card">
                    <div class="lc-head"><span class="lc-ico"><i data-ico="shieldCheck"></i></span><div><b>White List</b><span>свои люди</span></div></div>
                    <div class="lc-add">
                        <input type="text" id="wlInput" class="input-field mono" placeholder="ID пользователя">
                        <button onclick="addListId('whitelist')" class="btn btn-emerald"><i data-ico="plus"></i> Добавить</button>
                    </div>
                    <div id="wlChips" class="chips"></div>
                </div>
                <div class="black-card pad list-card bl-card">
                    <div class="lc-head"><span class="lc-ico"><i data-ico="shieldX"></i></span><div><b>Black List</b><span>помечаем отдельно</span></div></div>
                    <div class="lc-add">
                        <input type="text" id="blInput" class="input-field mono" placeholder="ID пользователя">
                        <button onclick="addListId('blacklist')" class="btn btn-danger"><i data-ico="plus"></i> Добавить</button>
                    </div>
                    <div id="blChips" class="chips"></div>
                </div>
            </div>
        </section>
        <section id="tab-tokens" class="tab-section">
            <div class="page-head">
                <div><h1><i data-ico="keyRound"></i> Токены и слоты</h1><p>Подключение аккаунтов Discord.</p></div>
            </div>
            <div class="grid-2">
                <div class="black-card pad">
                    <div class="card-label">Новый аккаунт Discord</div>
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
                    <div class="card-label">Слоты</div>
                    <div id="tokensList" class="pcard-grid" style="margin-top:16px"></div>
                </div>
            </div>
        </section>
        <section id="tab-history" class="tab-section">
            <div class="page-head">
                <div><h1><i data-ico="historyClock"></i> История парсингов</h1><p>Каждый запуск: кто, когда, сколько на трибуне.</p></div>
            </div>
            <div id="historyList" class="list-box"></div>
        </section>
    </main>
</div>
<div id="toastWrap" class="toast-wrap" aria-live="polite"></div>
<script src="/static/interface.js?v=3"></script>
</body>
</html>
"""

@app.get("/", response_class=HTMLResponse)
async def index_page():
    return HTMLResponse(content=HTML_TEMPLATE)

if __name__ == "__main__:
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run(app, host="0.0.0.0", port=port, reload=False)
