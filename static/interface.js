// static/interface.js
let lastParseResult = null;

// --- Управление вкладками ---
function switchTab(tabId, btn) {
    document.querySelectorAll('.tab-section').forEach(el => el.classList.remove('active'));
    document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));
    
    const target = document.getElementById(tabId);
    if (target) target.classList.add('active');
    if (btn) btn.classList.add('active');
}

// --- Авторизация (базовая заглушка для демонстрации перехода в дашборд) ---
function setAuthMode(mode) {
    document.querySelectorAll('.auth-mode-btn').forEach(b => b.classList.remove('active'));
    if (mode === 'login') {
        document.getElementById('modeLoginBtn').classList.add('active');
        document.getElementById('loginForm').style.display = 'block';
    } else {
        document.getElementById('modeRegisterBtn').classList.add('active');
        document.getElementById('loginForm').style.display = 'none'; // Упрощено для примера
    }
}

document.getElementById('loginForm')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const user = document.getElementById('loginUsername').value;
    const pass = document.getElementById('loginPassword').value;
    
    // Здесь должна быть реальная проверка, для демо просто пускаем дальше
    if (user && pass) {
        document.getElementById('authView').style.display = 'none';
        document.getElementById('dashboardView').style.display = 'block';
        showToast('Успешный вход в панель', 'success');
    }
});

function logout() {
    document.getElementById('dashboardView').style.display = 'none';
    document.getElementById('authView').style.display = 'flex';
    document.getElementById('loginUsername').value = '';
    document.getElementById('loginPassword').value = '';
}

// --- Парсинг (Главная функция) ---
async function runParser() {
    const token = document.getElementById('parseToken').value.trim();
    const channelId = document.getElementById('parseChannelId').value.trim();
    const roleId = document.getElementById('parseRoleId').value.trim();

    if (!token || !channelId) {
        showToast('Введите токен и ID трибуны', 'error');
        return;
    }

    const statusEl = document.getElementById('parseStatus');
    const titleEl = document.getElementById('psTitle');
    const subEl = document.getElementById('psSub');
    const btn = document.getElementById('runParseBtn');

    // UI: Состояние загрузки
    statusEl.setAttribute('data-kind', 'loading');
    titleEl.textContent = 'Парсинг...';
    subEl.textContent = 'Браузер запускается и подключается к Discord (это безопасно)';
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Обработка...';

    try {
        const response = await fetch('/api/parse', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                token: token,
                stage_channel_id: channelId,
                target_role_id: roleId,
                whitelist: [],
                blacklist: []
            })
        });

        const result = await response.json();

        if (!response.ok) {
            throw new Error(result.detail || 'Ошибка парсинга');
        }

        lastParseResult = result.data;
        displayParseResult(lastParseResult);
        
        statusEl.setAttribute('data-kind', 'success');
        titleEl.textContent = 'Готово!';
        subEl.textContent = `Найдено участников: ${lastParseResult.total_in_stage}`;
        showToast('Парсинг успешно завершен', 'success');

    } catch (err) {
        statusEl.setAttribute('data-kind', 'error');
        titleEl.textContent = 'Ошибка';
        subEl.textContent = err.message;
        showToast(err.message, 'error');
    } finally {
        btn.disabled = false;
        btn.innerHTML = '<i data-ico="radarSweep"></i> Запустить парсинг';
        // Переинициализация иконок, если они динамические
        if (typeof refreshIcons === 'function') refreshIcons();
    }
}

function displayParseResult(data) {
    document.getElementById('stTotal').textContent = data.total_in_stage;
    document.getElementById('stRole').textContent = data.count_role;
    document.getElementById('stWL').textContent = data.count_whitelist;
    document.getElementById('stHand').textContent = data.count_raised_hand;
    
    document.getElementById('parseOut').value = data.formatted_text;
}

// --- Утилиты ---
function copyOut() {
    const text = document.getElementById('parseOut').value;
    if (!text) return;
    navigator.clipboard.writeText(text).then(() => showToast('Скопировано в буфер обмена', 'success'));
}

function saveTxt() {
    const text = document.getElementById('parseOut').value;
    if (!text) return;
    const blob = new Blob([text], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `parse_result_${Date.now()}.txt`;
    a.click();
    URL.revokeObjectURL(url);
    showToast('Файл сохранен', 'success');
}

function showToast(message, type = 'info') {
    const wrap = document.getElementById('toastWrap');
    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    toast.textContent = message;
    wrap.appendChild(toast);
    
    // Анимация появления
    requestAnimationFrame(() => toast.classList.add('show'));
    
    setTimeout(() => {
        toast.classList.remove('show');
        setTimeout(() => toast.remove(), 300);
    }, 3000);
}

function loadState() {
    showToast('Данные обновлены', 'success');
}

// Инициализация при загрузке
document.addEventListener('DOMContentLoaded', () => {
    if (typeof refreshIcons === 'function') refreshIcons();
});
