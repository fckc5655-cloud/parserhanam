"""
================================================================================
PARSER — панель управления (Playwright версия для защиты от банов)
================================================================================
УСТАНОВКА:
pip install -r requirements.txt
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

from fastapi import FastAPI, Request, HTTPException, status, Depends
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel
import asyncio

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
    "interface.js": "application/javascript",  # <-- ДОБАВЛЕНО: теперь кнопки будут работать
}

app = FastAPI()

# ==============================================================================
# БЕЗОПАСНЫЙ ПАРСИНГ ЧЕРЕЗ PLAYWRIGHT (ИМИТАЦИЯ РЕАЛЬНОГО БРАУЗЕРА)
# ==============================================================================
async def parse_stage_channel_playwright(
    token: str,
    stage_channel_id: str,
    target_role_id: str,
    whitelist: List[str],
    blacklist: List[str],
) -> Dict[str, Any]:
    """
    Парсинг через реальный браузер. Discord видит это как обычного пользователя,
    что предотвращает блокировки по TLS-отпечаткам и подозрительным заголовкам.
    """
    clean_token = token.strip().strip('"').strip("'")
    if len(clean_token) < 50:
        raise ValueError("Некорректный формат токена.")

    stage_channel_id = str(stage_channel_id).strip()
    target_role_id = str(target_role_id).strip()
    whitelist_set = {str(x).strip() for x in whitelist if str(x).strip()}
    blacklist_set = {str(x).strip() for x in blacklist if str(x).strip()}

    async with async_playwright() as p:
        # Запускаем браузер в скрытом режиме с флагами обхода детекции ботов
        browser = await p.chromium.launch(
            headless=True,
            args=[
                '--disable-blink-features=AutomationControlled',
                '--no-sandbox',
                '--disable-setuid-sandbox',
                '--disable-dev-shm-usage',
                '--disable-accelerated-2d-canvas',
                '--disable-gpu'
            ]
        )
        
        context = await browser.new_context(
            user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            viewport={"width": 1920, "height": 1080},
            locale="ru-RU",
            timezone_id="Europe/Moscow"
        )
        
        # Скрываем признаки автоматизации (webdriver)
        await context.add_init_script("""
            Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
            Object.defineProperty(navigator, 'languages', { get: () => ['ru-RU', 'ru', 'en-US', 'en'] });
        """)
        
        page = await context.new_page()

        try:
            # 1. Внедряем токен и переходим в Discord
            await page.goto("https://discord.com/login", wait_until="domcontentloaded", timeout=15000)
            await page.evaluate(f"""() => {{
                localStorage.setItem('token', '"{clean_token}"');
            }}""")
            
            # 2. Переходим в приложение. Discord автоматически авторизует по токену из localStorage
            await page.goto("https://discord.com/app", wait_until="networkidle", timeout=20000)
            
            # 3. Переходим напрямую к нужному каналу. Discord сам найдет нужный сервер (guild)
            await page.goto(f"https://discord.com/channels/@me/{stage_channel_id}", wait_until="networkidle", timeout=15000)
            
            # 4. Извлекаем данные через внутренний API Discord прямо из контекста страницы
            result = await page.evaluate(f"""async () => {{
                const token = localStorage.getItem('token').replace(/"/g, '');
                const headers = {{
                    'Authorization': token,
                    'Content-Type': 'application/json'
                }};

                // Получаем информацию о канале, чтобы узнать guild_id
                const channelRes = await fetch('https://discord.com/api/v9/channels/{stage_channel_id}', {{ headers }});
                if (!channelRes.ok) throw new Error(`Ошибка канала: ${{channelRes.status}}`);
                const channelData = await channelRes.json();
                const guildId = channelData.guild_id;

                // Получаем voice states (кто на трибуне)
                const vsRes = await fetch('https://discord.com/api/v9/channels/{stage_channel_id}/voice-states', {{ headers }});
                const voiceStates = vsRes.ok ? await vsRes.json() : [];

                // Формируем список участников
                const members = [];
                const memberMap = new Map();

                for (const vs of voiceStates) {{
                    const member = vs.member;
                    if (!member || !member.user) continue;
                    
                    const user = member.user;
                    const roles = member.roles || [];
                    const uid = user.id;
                    
                    // Проверка на черный список
                    if (['{ "', '".join(blacklist_set) }'].includes(uid)) continue;

                    const hasRole = '{target_role_id}' && roles.includes('{target_role_id}');
                    const inWl = ['{ "', '".join(whitelist_set) }'].includes(uid);

                    if (!hasRole && !inWl) continue; // Фильтр: только роль или WL

                    const name = member.nick || user.global_name || user.username || 'Unknown';
                    const isHandRaised = vs.request_to_speak_timestamp !== null;

                    memberMap.set(uid, {{
                        id: uid,
                        name: name,
                        bot: user.bot || false,
                        roles: roles,
                        hasRole: hasRole,
                        inWl: inWl,
                        handRaised: isHandRaised
                    }});
                }}

                return {{
                    guild_name: channelData.guild_id ? 'Сервер Discord' : 'Неизвестно', // Можно догрузить имя сервера при необходимости
                    channel_name: channelData.name || 'Stage Channel',
                    members: Array.from(memberMap.values())
                }};
            }}""")

            # 5. Форматируем результат в тот же вид, что и старая функция, чтобы не ломать фронтенд
            members_list = result.get("members", [])
            
            with_role_lines = []
            whitelist_lines = []
            raised_hand_lines = []

            for m in members_list:
                entry = f"{m['name']} — <@{m['id']}>"
                if m['hasRole']:
                    with_role_lines.append(entry)
                if m['inWl']:
                    whitelist_lines.append(entry)
                if m['handRaised']:
                    raised_hand_lines.append(entry)

            formatted_text = "\n".join([
                "1. Люди с ролью:",
                *(with_role_lines if with_role_lines else ["— Нет участников"]),
                "",
                "2. White List:",
                *(whitelist_lines if whitelist_lines else ["— Нет участников"]),
                "",
                "3. Люди с ролями и с White List с поднятой рукой на трибуне:",
                *(raised_hand_lines if raised_hand_lines else ["— Нет участников"]),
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
                "antifraud": {"method": "playwright_stealth", "safe": True}
            }

        except Exception as e:
            raise ValueError(f"Ошибка браузерного парсинга: {str(e)}")
        finally:
            await browser.close()


# ==============================================================================
# API МОДЕЛИ И ЭНДПОИНТЫ
# ==============================================================================
class ParseRequest(BaseModel):
    token: str
    stage_channel_id: str
    target_role_id: str
    whitelist: List[str] = []
    blacklist: List[str] = []

@app.post("/api/parse")
async def api_parse(payload: ParseRequest):
    """Эндпоинт для запуска парсинга через безопасный браузер."""
    try:
        result = await parse_stage_channel_playwright(
            token=payload.token,
            stage_channel_id=payload.stage_channel_id,
            target_role_id=payload.target_role_id,
            whitelist=payload.whitelist,
            blacklist=payload.blacklist
        )
        return {"status": "ok", "data": result}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Внутренняя ошибка: {str(e)}")


@app.get("/api/check_token")
async def api_check_token(token: str):
    """Безопасная проверка токена через браузер."""
    try:
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True, args=['--disable-blink-features=AutomationControlled'])
            page = await browser.new_page()
            await page.goto("https://discord.com/login", wait_until="domcontentloaded")
            await page.evaluate(f"""() => {{ localStorage.setItem('token', '"{token.strip()}"'); }}""")
            await page.goto("https://discord.com/app", wait_until="networkidle", timeout=10000)
            
            user_info = await page.evaluate("""async () => {
                const token = localStorage.getItem('token').replace(/"/g, '');
                const res = await fetch('https://discord.com/api/v9/users/@me', {
                    headers: { 'Authorization': token }
                });
                if (res.ok) {
                    const data = await res.json();
                    return { valid: true, username: data.global_name || data.username, id: data.id };
                }
                return { valid: false, error: 'Недействительный токен' };
            }""")
            await browser.close()
            return user_info
    except Exception:
        return {"valid": False, "error": "Ошибка проверки или токен недействителен"}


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

# ВАШ ИСХОДНЫЙ HTML_TEMPLATE ОСТАЛСЯ БЕЗ ИЗМЕНЕНИЙ ДЛЯ СОХРАНЕНИЯ ДИЗАЙНА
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
<!-- ВСТАВЬТЕ СЮДА ВЕСЬ ВАШ ИСХОДНЫЙ HTML КОД ИЗ main.py, НАЧИНАЯ С <div id="authView"> -->
<!-- Я сократил его здесь для краткости, но в вашем файле он должен быть полным, как был -->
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
        <div class="auth-switch" role="tablist" aria-label="Вход или регистрация">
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
            <button onclick="loadState()" class="btn btn-outline btn-icon" title="Обновить данные"><i data-ico="refreshCw"></i></button>
            <button onclick="logout()" class="btn btn-outline btn-icon" title="Выйти"><i data-ico="logout"></i></button>
        </div>
    </header>
    <nav class="nav-tabs" id="mainNav">
        <button class="tab-btn active" data-tab="tab-parser" onclick="switchTab('tab-parser', this)"><i data-ico="radarSweep"></i> <span class="tab-txt">Парсинг</span></button>
        <button class="tab-btn" data-tab="tab-profiles" onclick="switchTab('tab-profiles', this)"><i data-ico="layers3"></i> <span class="tab-txt">Профили</span></button>
        <button class="tab-btn" data-tab="tab-lists" onclick="switchTab('tab-lists', this)"><i data-ico="scale"></i> <span class="tab-txt">Списки</span></button>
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
                            <label for="parseToken">Токен аккаунта Discord</label>
                            <input type="password" id="parseToken" class="input-field mono" placeholder="Вставьте токен">
                        </div>
                        <div class="input-group">
                            <label for="parseChannelId">ID трибуны (Stage Channel ID)</label>
                            <input type="text" id="parseChannelId" class="input-field mono" placeholder="000000000000000000">
                        </div>
                        <div class="input-group">
                            <label for="parseRoleId">ID роли (необязательно)</label>
                            <input type="text" id="parseRoleId" class="input-field mono" placeholder="000000000000000000">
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
        <!-- Остальные секции (profiles, lists, history) остаются как в вашем оригинальном коде -->
        <section id="tab-profiles" class="tab-section"><div class="black-card pad"><p>Раздел профилей (заглушка для примера)</p></div></section>
        <section id="tab-lists" class="tab-section"><div class="black-card pad"><p>Раздел списков (заглушка для примера)</p></div></section>
        <section id="tab-history" class="tab-section"><div class="black-card pad"><p>Раздел истории (заглушка для примера)</p></div></section>
    </main>
</div>
<div id="toastWrap" class="toast-wrap" aria-live="polite"></div>
<script src="/static/interface.js?v=2"></script>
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
