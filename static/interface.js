let currentUser = null;
let accounts = [];
let profiles = [];
let whitelist = [];
let blacklist = [];

document.addEventListener('DOMContentLoaded', () => {
    checkAuth();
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
            showToast('Вход выполнен', 'success');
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
            showToast('Регистрация успешна! Войдите.', 'success');
            setAuthMode('login');
        } else {
            showToast(data.detail || 'Ошибка', 'error');
        }
    } catch (err) {
        showToast('Ошибка соединения', 'error');
    }
});

async function logout() {
    await fetch('/api/logout', { method: 'POST' });
    currentUser = null;
    showAuth();
}

function switchTab(tabId, btn) {
    document.querySelectorAll('.tab-section').forEach(el => el.classList.remove('active'));
    document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));
    const target = document.getElementById(tabId);
    if (target) target.classList.add('active');
    if (btn) btn.classList.add('active');
}

async function loadAllData() {
    await Promise.all([loadAccounts(), loadProfiles(), loadLists(), loadHistory()]);
}

async function loadState() {
    await loadAllData();
    showToast('Обновлено', 'success');
}

async function loadAccounts() {
    try {
        const res = await fetch('/api/accounts');
        const data = await res.json();
        accounts = data.accounts || [];
        renderAccounts();
        renderSlotSelect();
    } catch (err) { console.error(err); }
}

function renderAccounts() {
    const list = document.getElementById('tokensList');
    if (!list) return;
    list.innerHTML = accounts.map(acc => `
        <div class="pcard">
            <div class="pcard-head"><b>${acc.label || acc.username || 'Unknown'}</b>
            <span class="badge ${acc.status === 'valid' ? 'ok' : 'bad'}">${acc.status}</span></div>
            <div class="pcard-body">
                <div>ID: ${acc.user_id || '—'}</div>
            </div>
            <button onclick="deleteAccount('${acc.id}')" class="btn btn-danger btn-sm">Удалить</button>
        </div>
    `).join('') || '<p>Нет токенов</p>';
}

function renderSlotSelect() {
    const select = document.getElementById('selectSlot');
    if (!select) return;
    select.innerHTML = accounts.length
        ? accounts.map(acc => `<option value="${acc.token}">${acc.label || acc.username}</option>`).join('')
        : '<option value="">Нет слотов</option>';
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
            showToast(data.detail || 'Ошибка', 'error');
        }
    } catch (err) {
        showToast('Ошибка соединения', 'error');
    }
});

async function deleteAccount(id) {
    if (!confirm('Удалить?')) return;
    await fetch(`/api/accounts/${id}`, { method: 'DELETE' });
    await loadAccounts();
    showToast('Удалено', 'success');
}

async function loadProfiles() {
    try {
        const res = await fetch('/api/profiles');
        const data = await res.json();
        profiles = data.profiles || [];
        renderProfiles();
        renderProfileSelect();
    } catch (err) { console.error(err); }
}

function renderProfiles() {
    const list = document.getElementById('profilesList');
    if (!list) return;
    list.innerHTML = profiles.map(p => `
        <div class="pcard">
            <div class="pcard-head"><b>${p.name}</b></div>
            <div class="pcard-body">
                <div>Канал: ${p.channel_id}</div>
                <div>Роль: ${p.role_id}</div>
            </div>
            <button onclick="deleteProfile('${p.id}')" class="btn btn-danger btn-sm">Удалить</button>
        </div>
    `).join('') || '<p>Нет профилей</p>';
}

function renderProfileSelect() {
    const select = document.getElementById('selectProfile');
    if (!select) return;
    select.innerHTML = profiles.length
        ? profiles.map(p => `<option value="${p.id}" data-channel="${p.channel_id}" data-role="${p.role_id}">${p.name}</option>`).join('')
        : '<option value="">Нет профилей</option>';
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
        if (res.ok) {
            showToast('Сохранено', 'success');
            document.getElementById('profileForm').reset();
            await loadProfiles();
        } else {
            const data = await res.json();
            showToast(data.detail || 'Ошибка', 'error');
        }
    } catch (err) {
        showToast('Ошибка соединения', 'error');
    }
});

async function deleteProfile(id) {
    if (!confirm('Удалить?')) return;
    await fetch(`/api/profiles/${id}`, { method: 'DELETE' });
    await loadProfiles();
}

async function loadLists() {
    try {
        const res = await fetch('/api/lists');
        const data = await res.json();
        whitelist = data.whitelist || [];
        blacklist = data.blacklist || [];
        renderLists();
    } catch (err) { console.error(err); }
}

function renderLists() {
    const wlChips = document.getElementById('wlChips');
    const blChips = document.getElementById('blChips');
    if (wlChips) wlChips.innerHTML = whitelist.map(id =>
        `<span class="chip">${id} <button onclick="removeFromList('whitelist', '${id}')">×</button></span>`
    ).join('') || '<p>Пусто</p>';
    if (blChips) blChips.innerHTML = blacklist.map(id =>
        `<span class="chip">${id} <button onclick="removeFromList('blacklist', '${id}')">×</button></span>`
    ).join('') || '<p>Пусто</p>';
}

async function addListId(listType) {
    const input = document.getElementById(listType === 'whitelist' ? 'wlInput' : 'blInput');
    const user_id = input.value.trim();
    if (!user_id) return;
    try {
        const res = await fetch(`/api/lists/${listType}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ user_id })
        });
        if (res.ok) {
            input.value = '';
            await loadLists();
            showToast('Добавлено', 'success');
        } else {
            const data = await res.json();
            showToast(data.detail || 'Ошибка', 'error');
        }
    } catch (err) {
        showToast('Ошибка соединения', 'error');
    }
}

async function removeFromList(listType, userId) {
    await fetch(`/api/lists/${listType}/${userId}`, { method: 'DELETE' });
    await loadLists();
}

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
            body: JSON.stringify({ token, stage_channel_id: channelId, target_role_id: roleId || '', whitelist, blacklist })
        });
        const result = await response.json();
        if (!response.ok) throw new Error(result.detail || 'Ошибка');
        document.getElementById('stTotal').textContent = result.data.total_in_stage;
        document.getElementById('stRole').textContent = result.data.count_role;
        document.getElementById('stWL').textContent = result.data.count_whitelist;
        document.getElementById('stHand').textContent = result.data.count_raised_hand;
        document.getElementById('parseOut').value = result.data.formatted_text;
        statusEl.setAttribute('data-kind', 'success');
        titleEl.textContent = 'Готово!';
        subEl.textContent = `Найдено: ${result.data.total_in_stage}`;
        showToast('Парсинг завершён', 'success');
        await loadHistory();
    } catch (err) {
        statusEl.setAttribute('data-kind', 'error');
        titleEl.textContent = 'Ошибка';
        subEl.textContent = err.message;
        showToast(err.message, 'error');
    } finally {
        btn.disabled = false;
    }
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
    a.download = `parse_${Date.now()}.txt`;
    a.click();
    URL.revokeObjectURL(url);
}

async function loadHistory() {
    try {
        const res = await fetch('/api/history');
        const data = await res.json();
        const list = document.getElementById('historyList');
        if (!list) return;
        list.innerHTML = (data.history || []).map(h => `
            <div class="list-item">
                <b>Канал ${h.channel_id}</b>
                <span>${new Date(h.timestamp * 1000).toLocaleString()}</span>
                <span>Всего: ${h.total} | С ролью: ${h.with_role} | WL: ${h.whitelist} | Рука: ${h.raised_hand}</span>
            </div>
        `).join('') || '<p>История пуста</p>';
    } catch (err) { console.error(err); }
}

function showToast(message, type = 'info') {
    const wrap = document.getElementById('toastWrap');
    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    toast.textContent = message;
    wrap.appendChild(toast);
    setTimeout(() => toast.remove(), 3000);
}
