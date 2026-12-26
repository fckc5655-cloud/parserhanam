// static/interface.js
let currentUser = null;
let accounts = [];
let profiles = [];
let whitelist = [];
let blacklist = [];
let lastParseResult = null;

// --- Инициализация ---
document.addEventListener('DOMContentLoaded', () => {
    checkAuth();
    if (typeof refreshIcons === 'function') refreshIcons();
});

async function checkAuth() {
    try {
        const res = await fetch('/api/me');
        if (res.ok) {
            currentUser = await res.json();
            showDashboard();
        } else {
            showAuth();
        }
    } catch {
        showAuth();
    }
}

function showAuth() {
    document.getElementById('authView').style.display = 'flex';
    document.getElementById('dashboardView').style.display = 'none';
}

function showDashboard() {
    document.getElementById('authView').style.display = 'none';
    document.getElementById('dashboardView').style.display = 'block';
    loadAllData();
}

// --- Авторизация ---
function setAuthMode(mode) {
    document.querySelectorAll('.auth-mode-btn').forEach(b => b.classList.remove('active'));
    if (mode === 'login') {
        document.getElementById('modeLoginBtn').classList.add('active');
        document.getElementById('loginForm').style.display = 'block';
        document.getElementById('registerForm').style.display = 'none';
    } else {
        document.getElementById('modeRegisterBtn').classList.add('active');
        document.getElementById('loginForm').style.display = 'none';
        document.getElementById('registerForm').style.display = 'block';
    }
}

document.getElementById('loginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const username = document.getElementById('loginUsername').value;
    const password = document.getElementById('loginPassword').value;
    
    try {
        const res = await fetch('/api/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username, password })
        });
        const data = await res.json();
        if (res.ok) {
            currentUser = data.user;
            showDashboard();
            showToast('Успешный вход', 'success');
        } else {
            showToast(data.detail || 'Ошибка входа', 'error');
        }
    } catch (err) {
        showToast('Ошибка соединения', 'error');
    }
});

document.getElementById('registerForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const username = document.getElementById('regUsername').value;
    const password = document.getElementById('regPassword').value;
    
    try {
        const res = await fetch('/api/register', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username, password })
        });
        const data = await res.json();
        if (res.ok) {
            showToast('Регистрация успешна! Теперь войдите.', 'success');
            setAuthMode('login');
            document.getElementById('loginUsername').value = username;
        } else {
            showToast(data.detail || 'Ошибка регистрации', 'error');
        }
    } catch (err) {
        showToast('Ошибка соединения', 'error');
    }
});

async function logout() {
    await fetch('/api/logout', { method: 'POST' });
    currentUser = null;
    showAuth();
    showToast('Вы вышли из системы', 'success');
}

// --- Вкладки ---
function switchTab(tabId, btn) {
    document.querySelectorAll('.tab-section').forEach(el => el.classList.remove('active'));
    document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));
    const target = document.getElementById(tabId);
    if (target) target.classList.add('active');
    if (btn) btn.classList.add('active');
}

// --- Загрузка данных ---
async function loadAllData() {
    await Promise.all([
        loadAccounts(),
        loadProfiles(),
        loadLists(),
        loadHistory()
    ]);
}

async function loadState() {
    await loadAllData();
    showToast('Данные обновлены', 'success');
}

// --- Токены ---
async function loadAccounts() {
    try {
        const res = await fetch('/api/accounts');
        const data = await res.json();
        accounts = data.accounts || [];
        renderAccounts();
        renderSlotSelect();
    } catch (err) {
        console.error('Ошибка загрузки токенов:', err);
    }
}

function renderAccounts() {
    const list = document.getElementById('tokensList');
    if (!list) return;
    list.innerHTML = accounts.map(acc => `
        <div class="pcard">
            <div class="pcard-head">
                <b>${acc.label || acc.username || 'Unknown'}</b>
                <span class="badge ${acc.status === 'valid' ? 'ok' : 'bad'}">${acc.status}</span>
            </div>
            <div class="pcard-body">
                <div class="kv-row"><span class="k">ID</span><span class="v mono">${acc.user_id || '—'}</span></div>
                <div class="kv-row"><span class="k">Добавлен</span><span class="v">${new Date(acc.added_at * 1000).toLocaleDateString()}</span></div>
            </div>
            <button onclick="deleteAccount('${acc.id}')" class="btn btn-danger btn-sm"><i data-ico="trash"></i> Удалить</button>
        </div>
    `).join('') || '<p class="muted">Нет добавленных токенов</p>';
    if (typeof refreshIcons === 'function') refreshIcons();
}

function renderSlotSelect() {
    const select = document.getElementById('selectSlot');
    if (!select) return;
    select.innerHTML = accounts.map(acc => 
        `<option value="${acc.token}">${acc.label || acc.username || 'Unknown'}</option>`
    ).join('') || '<option value="">Нет доступных слотов</option>';
}

document.getElementById('tokenForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const label = document.getElementById('tokLabel').value;
    const token = document.getElementById('tokValue').value;
    
    try {
        const res = await fetch('/api/accounts', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ token, label })
        });
        const data = await res.json();
        if (res.ok) {
            showToast('Токен добавлен', 'success');
            document.getElementById('tokenForm').reset();
            await loadAccounts();
        } else {
            showToast(data.detail || 'Ошибка добавления', 'error');
        }
    } catch (err) {
        showToast('Ошибка соединения', 'error');
    }
});

async function deleteAccount(id) {
    if (!confirm('Удалить этот токен?')) return;
    try {
        await fetch(`/api/accounts/${id}`, { method: 'DELETE' });
        showToast('Токен удален', 'success');
        await loadAccounts();
    } catch (err) {
        showToast('Ошибка удаления', 'error');
    }
}

// --- Профили ---
async function loadProfiles() {
    try {
        const res = await fetch('/api/profiles');
        const data = await res.json();
        profiles = data.profiles || [];
        renderProfiles();
        renderProfileSelect();
    } catch (err) {
        console.error('Ошибка загрузки профилей:', err);
    }
}

function renderProfiles() {
    const list = document.getElementById('profilesList');
    if (!list) return;
    list.innerHTML = profiles.map(p => `
        <div class="pcard">
            <div class="pcard-head"><b>${p.name}</b></div>
            <div class="pcard-body">
                <div class="kv-row"><span class="k">Канал</span><span class="v mono">${p.channel_id}</span></div>
                <div class="kv-row"><span class="k">Роль</span><span class="v mono">${p.role_id}</span></div>
            </div>
            <button onclick="deleteProfile('${p.id}')" class="btn btn-danger btn-sm"><i data-ico="trash"></i> Удалить</button>
        </div>
    `).join('') || '<p class="muted">Нет сохраненных профилей</p>';
    if (typeof refreshIcons === 'function') refreshIcons();
}

function renderProfileSelect() {
    const select = document.getElementById('selectProfile');
    if (!select) return;
    select.innerHTML = profiles.map(p => 
        `<option value="${p.id}" data-channel="${p.channel_id}" data-role="${p.role_id}">${p.name}</option>`
    ).join('') || '<option value="">Нет профилей</option>';
}

document.getElementById('profileForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = document.getElementById('profName').value;
    const channel_id = document.getElementById('profChannel').value;
    const role_id = document.getElementById('profRole').value;
    
    try {
        const res = await fetch('/api/profiles', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name, channel_id, role_id })
        });
        const data = await res.json();
        if (res.ok) {
            showToast('Профиль сохранен', 'success');
            document.getElementById('profileForm').reset();
            await loadProfiles();
        } else {
            showToast(data.detail || 'Ошибка сохранения', 'error');
        }
    } catch (err) {
        showToast('Ошибка соединения', 'error');
    }
});

async function deleteProfile(id) {
    if (!confirm('Удалить этот профиль?')) return;
    try {
        await fetch(`/api/profiles/${id}`, { method: 'DELETE' });
        showToast('Профиль удален', 'success');
        await loadProfiles();
    } catch (err) {
        showToast('Ошибка удаления', 'error');
    }
}

// --- Списки ---
async function loadLists() {
    try {
        const res = await fetch('/api/lists');
        const data = await res.json();
        whitelist = data.whitelist || [];
        blacklist = data.blacklist || [];
        renderLists();
    } catch (err) {
        console.error('Ошибка загрузки списков:', err);
    }
}

function renderLists() {
    const wlChips = document.getElementById('wlChips');
    const blChips = document.getElementById('blChips');
    if (wlChips) {
        wlChips.innerHTML = whitelist.map(id => 
            `<span class="chip">${id} <button onclick="removeFromList('whitelist', '${id}')">×</button></span>`
        ).join('') || '<p class="muted">Список пуст</p>';
    }
    if (blChips) {
        blChips.innerHTML = blacklist.map(id => 
            `<span class="chip">${id} <button onclick="removeFromList('blacklist', '${id}')">×</button></span>`
        ).join('') || '<p class="muted">Список пуст</p>';
    }
}

async function addListId(listType) {
    const input = document.getElementById(listType === 'whitelist' ? 'wlInput' : 'blInput');
    const userId = input.value.trim();
    if (!userId) return;
    
    try {
        const res = await fetch(`/api/lists/${listType}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ user_id: userId })
        });
        if (res.ok) {
            input.value = '';
            await loadLists();
            showToast('ID добавлен', 'success');
        } else {
            const data = await res.json();
            showToast(data.detail || 'Ошибка', 'error');
        }
    } catch (err) {
        showToast('Ошибка соединения', 'error');
    }
}

async function removeFromList(listType, userId) {
    try {
        await fetch(`/api/lists/${listType}/${userId}`, { method: 'DELETE' });
        await loadLists();
        showToast('ID удален', 'success');
    } catch (err) {
        showToast('Ошибка удаления', 'error');
    }
}

// --- Парсинг ---
async function runParser() {
    const slotSelect = document.getElementById('selectSlot');
    const profileSelect = document.getElementById('selectProfile');
    
    const token = slotSelect.value;
    const selectedOption = profileSelect.options[profileSelect.selectedIndex];
    const channelId = selectedOption?.dataset.channel;
    const roleId = selectedOption?.dataset.role;
    
    if (!token || !channelId) {
        showToast('Выберите слот и профиль', 'error');
        return;
    }
    
    const statusEl = document.getElementById('parseStatus');
    const titleEl = document.getElementById('psTitle');
    const subEl = document.getElementById('psSub');
    const btn = document.getElementById('runParseBtn');
    
    statusEl.setAttribute('data-kind', 'loading');
    titleEl.textContent = 'Парсинг...';
    subEl.textContent = 'Браузер подключается к Discord';
    btn.disabled = true;
    
    try {
        const response = await fetch('/api/parse', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                token,
                stage_channel_id: channelId,
                target_role_id: roleId || '',
                whitelist,
                blacklist
            })
        });
        
        const result = await response.json();
        if (!response.ok) throw new Error(result.detail || 'Ошибка парсинга');
        
        lastParseResult = result.data;
        displayParseResult(lastParseResult);
        
        statusEl.setAttribute('data-kind', 'success');
        titleEl.textContent = 'Готово!';
        subEl.textContent = `Найдено участников: ${lastParseResult.total_in_stage}`;
        showToast('Парсинг завершен', 'success');
        await loadHistory();
    } catch (err) {
        statusEl.setAttribute('data-kind', 'error');
        titleEl.textContent = 'Ошибка';
        subEl.textContent = err.message;
        showToast(err.message, 'error');
    } finally {
        btn.disabled = false;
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

function copyOut() {
    const text = document.getElementById('parseOut').value;
    if (!text) return;
    navigator.clipboard.writeText(text).then(() => showToast('Скопировано', 'success'));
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

// --- История ---
async function loadHistory() {
    try {
        const res = await fetch('/api/history');
        const data = await res.json();
        renderHistory(data.history || []);
    } catch (err) {
        console.error('Ошибка загрузки истории:', err);
    }
}

function renderHistory(history) {
    const list = document.getElementById('historyList');
    if (!list) return;
    list.innerHTML = history.map(h => `
        <div class="list-item">
            <div class="li-main">
                <b>Канал ${h.channel_id}</b>
                <span class="muted">${new Date(h.timestamp * 1000).toLocaleString()}</span>
            </div>
            <div class="li-stats">
                <span>Всего: ${h.total}</span>
                <span>С ролью: ${h.with_role}</span>
                <span>WL: ${h.whitelist}</span>
                <span>Рука: ${h.raised_hand}</span>
            </div>
        </div>
    `).join('') || '<p class="muted">История пуста</p>';
}

// --- Уведомления ---
function showToast(message, type = 'info') {
    const wrap = document.getElementById('toastWrap');
    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    toast.textContent = message;
    wrap.appendChild(toast);
    requestAnimationFrame(() => toast.classList.add('show'));
    setTimeout(() => {
        toast.classList.remove('show');
        setTimeout(() => toast.remove(), 300);
    }, 3000);
}
