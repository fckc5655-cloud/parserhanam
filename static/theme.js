/* ==========================================================================
   PARSER — theme.js
   Темы, свой фон (картинка / ссылка / градиент), свой цвет акцента,
   режим производительности. Всё хранится в localStorage браузера.
   Подключать в <head> БЕЗ defer — чтобы тема применялась до отрисовки.
   ========================================================================== */
(function () {
    'use strict';
 
    var KEY = 'parserTheme_v1';
    var root = document.documentElement;
 
    var THEMES = [
        { id: 'violet',  name: 'Violet',  color: 'linear-gradient(135deg,#7c3aed,#06b6d4)' },
        { id: 'ocean',   name: 'Ocean',   color: 'linear-gradient(135deg,#0e74eb,#22d3ee)' },
        { id: 'emerald', name: 'Emerald', color: 'linear-gradient(135deg,#059669,#84cc16)' },
        { id: 'sunset',  name: 'Sunset',  color: 'linear-gradient(135deg,#ea580c,#f43f5e)' },
        { id: 'rose',    name: 'Rose',    color: 'linear-gradient(135deg,#db2777,#a855f7)' },
        { id: 'neon',    name: 'Neon',    color: 'linear-gradient(135deg,#d946ef,#22d3ee)' },
        { id: 'mono',    name: 'Mono',    color: 'linear-gradient(135deg,#94a3b8,#e2e8f0)' }
    ];
 
    var DEFAULTS = {
        theme: 'violet',
        accent: '',            // свой цвет акцента (#rrggbb) или пусто
        bgMode: 'none',        // none | image | gradient
        bgImage: '',           // dataURL или https-ссылка
        bgC1: '#1e1b4b',
        bgC2: '#0c4a6e',
        blur: 0,               // размытие фона, px
        dim: 45,               // затемнение фона, %
        glass: 14,             // размытие стекла, px
        fx: 'full'             // full | lite
    };
 
    var cfg = load();
 
    /* ---------- хранилище ---------- */
    function load() {
        var out = {};
        var saved = {};
        try { saved = JSON.parse(localStorage.getItem(KEY) || '{}') || {}; } catch (e) { saved = {}; }
        for (var k in DEFAULTS) { out[k] = (saved[k] !== undefined) ? saved[k] : DEFAULTS[k]; }
        return out;
    }
 
    function save() {
        try {
            localStorage.setItem(KEY, JSON.stringify(cfg));
            return true;
        } catch (e) {
            return false; // переполнено хранилище (слишком большая картинка)
        }
    }
 
    /* ---------- цвета ---------- */
    function hexToRgb(hex) {
        var m = /^#?([0-9a-f]{6})$/i.exec(hex || '');
        if (!m) return null;
        var n = parseInt(m[1], 16);
        return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
    }
 
    function lighten(rgb, amt) {
        return 'rgb(' + rgb.map(function (v) { return Math.round(v + (255 - v) * amt); }).join(',') + ')';
    }
 
    function safeUrl(u) {
        u = String(u || '').trim();
        if (/^https?:\/\//i.test(u) || /^data:image\/(jpeg|png|webp|gif);base64,/i.test(u)) {
            return u.replace(/["'()\s]/g, function (c) { return encodeURIComponent(c); });
        }
        return '';
    }
 
    /* ---------- применение ---------- */
    var bgEl = null;
 
    function ensureBgEl() {
        if (bgEl || !document.body) return;
        bgEl = document.createElement('div');
        bgEl.className = 'bg-custom';
        document.body.insertBefore(bgEl, document.body.firstChild);
    }
 
    function apply() {
        root.setAttribute('data-theme', cfg.theme);
        root.setAttribute('data-fx', cfg.fx);
 
        // свой акцент
        var rgb = hexToRgb(cfg.accent);
        if (rgb) {
            root.style.setProperty('--p-rgb', rgb.join(' '));
            root.style.setProperty('--primary-light', lighten(rgb, 0.45));
        } else {
            root.style.removeProperty('--p-rgb');
            root.style.removeProperty('--primary-light');
        }
 
        root.style.setProperty('--glass-blur', cfg.fx === 'lite' ? '0px' : cfg.glass + 'px');
        root.style.setProperty('--bg-blur', cfg.blur + 'px');
        root.style.setProperty('--bg-dim', String(cfg.dim / 100));
 
        // фон
        var bgImg = '';
        if (cfg.bgMode === 'image') {
            var u = safeUrl(cfg.bgImage);
            if (u) bgImg = 'url("' + u + '")';
        } else if (cfg.bgMode === 'gradient') {
            bgImg = 'linear-gradient(135deg,' + cfg.bgC1 + ',' + cfg.bgC2 + ')';
        }
 
        if (bgImg) {
            ensureBgEl();
            if (bgEl) bgEl.style.backgroundImage = bgImg;
            root.setAttribute('data-bg', 'custom');
        } else {
            root.removeAttribute('data-bg');
            if (bgEl) bgEl.style.backgroundImage = '';
        }
 
        syncUi();
    }
 
    // применяем сразу (до отрисовки body)
    apply();
 
    /* ---------- загрузка картинки со сжатием ---------- */
    function fileToDataUrl(file, cb) {
        if (!file || !/^image\//.test(file.type)) { cb(null); return; }
        var reader = new FileReader();
        reader.onload = function () {
            var img = new Image();
            img.onload = function () {
                var max = 1600;
                var scale = Math.min(1, max / Math.max(img.width, img.height));
                var c = document.createElement('canvas');
                c.width = Math.round(img.width * scale);
                c.height = Math.round(img.height * scale);
                c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
                cb(c.toDataURL('image/jpeg', 0.82));
            };
            img.onerror = function () { cb(null); };
            img.src = reader.result;
        };
        reader.onerror = function () { cb(null); };
        reader.readAsDataURL(file);
    }
 
    /* ---------- интерфейс панели ---------- */
    var panel, fab, els = {};
 
    function h(tag, cls, html) {
        var e = document.createElement(tag);
        if (cls) e.className = cls;
        if (html !== undefined) e.innerHTML = html;
        return e;
    }
 
    function notify(msg, type) {
        var wrap = document.getElementById('toastWrap');
        if (!wrap) return;
        var el = h('div', 'toast ' + (type || 'ok'));
        var icon = h('i', 'fa-solid ' + (type === 'err' ? 'fa-circle-exclamation' : 'fa-circle-check'));
        var span = h('span');
        span.textContent = msg;
        el.appendChild(icon); el.appendChild(span);
        wrap.appendChild(el);
        setTimeout(function () { el.remove(); }, 3200);
    }
 
    function build() {
        ensureBgEl();
        apply();
 
        fab = h('button', 'theme-fab', '<i class="fa-solid fa-palette"></i>');
        fab.type = 'button';
        fab.title = 'Оформление';
        fab.setAttribute('aria-label', 'Оформление');
 
        panel = h('div', 'theme-panel');
        panel.setAttribute('role', 'dialog');
        panel.setAttribute('aria-label', 'Настройки оформления');
 
        // заголовок
        var title = h('div', 'tp-title', '<i class="fa-solid fa-wand-magic-sparkles"></i><span>Оформление</span>');
        var closeBtn = h('button', '', '<i class="fa-solid fa-xmark"></i>');
        closeBtn.type = 'button';
        closeBtn.setAttribute('aria-label', 'Закрыть');
        title.appendChild(closeBtn);
        panel.appendChild(title);
 
        // темы
        panel.appendChild(h('div', 'tp-label', '<span><i class="fa-solid fa-swatchbook"></i> Тема</span>'));
        var themesBox = h('div', 'tp-themes');
        THEMES.forEach(function (t) {
            var b = h('button', 'tp-theme', '<span class="tp-swatch"></span><span>' + t.name + '</span>');
            b.type = 'button';
            b.dataset.theme = t.id;
            b.firstChild.style.background = t.color;
            b.addEventListener('click', function () { cfg.theme = t.id; cfg.accent = ''; save(); apply(); });
            themesBox.appendChild(b);
        });
        panel.appendChild(themesBox);
 
        // свой акцент
        panel.appendChild(h('div', 'tp-label', '<span><i class="fa-solid fa-droplet"></i> Свой цвет акцента</span>'));
        var accRow = h('div', 'tp-row');
        els.accent = h('input', 'tp-color'); els.accent.type = 'color'; els.accent.value = '#7c3aed';
        var accReset = h('button', 'tp-btn', '<i class="fa-solid fa-rotate-left"></i> Сбросить');
        accReset.type = 'button';
        els.accent.addEventListener('input', function () { cfg.accent = els.accent.value; save(); apply(); });
        accReset.addEventListener('click', function () { cfg.accent = ''; save(); apply(); });
        accRow.appendChild(els.accent); accRow.appendChild(accReset);
        panel.appendChild(accRow);
 
        // фон
        panel.appendChild(h('div', 'tp-label', '<span><i class="fa-solid fa-image"></i> Фон</span>'));
        var seg = h('div', 'tp-seg');
        [['none', 'Стандарт'], ['image', 'Картинка'], ['gradient', 'Градиент']].forEach(function (m) {
            var b = h('button', '', m[1]); b.type = 'button'; b.dataset.mode = m[0];
            b.addEventListener('click', function () { cfg.bgMode = m[0]; save(); apply(); });
            seg.appendChild(b);
        });
        panel.appendChild(seg);
        els.seg = seg;
 
        // блок картинки
        els.imgBox = h('div');
        var urlRow = h('div', 'tp-row'); urlRow.style.marginTop = '10px';
        els.url = h('input', 'tp-input'); els.url.type = 'url'; els.url.placeholder = 'Ссылка на картинку (https://...)';
        var urlBtn = h('button', 'tp-btn', '<i class="fa-solid fa-link"></i>'); urlBtn.type = 'button'; urlBtn.title = 'Применить ссылку';
        urlBtn.addEventListener('click', function () {
            var u = safeUrl(els.url.value);
            if (!u) { notify('Нужна ссылка вида https://...', 'err'); return; }
            cfg.bgImage = els.url.value.trim(); cfg.bgMode = 'image';
            save(); apply();
        });
        urlRow.appendChild(els.url); urlRow.appendChild(urlBtn);
 
        els.file = h('input'); els.file.type = 'file'; els.file.accept = 'image/*'; els.file.style.display = 'none';
        var fileBtn = h('button', 'tp-btn full', '<i class="fa-solid fa-upload"></i> Загрузить с устройства');
        fileBtn.type = 'button'; fileBtn.style.marginTop = '8px';
        fileBtn.addEventListener('click', function () { els.file.click(); });
        els.file.addEventListener('change', function () {
            var f = els.file.files && els.file.files[0];
            fileToDataUrl(f, function (data) {
                if (!data) { notify('Не удалось прочитать картинку', 'err'); return; }
                cfg.bgImage = data; cfg.bgMode = 'image';
                if (!save()) notify('Картинка слишком большая — сохранится только до перезагрузки', 'err');
                apply();
            });
            els.file.value = '';
        });
        els.imgBox.appendChild(urlRow); els.imgBox.appendChild(fileBtn); els.imgBox.appendChild(els.file);
        els.imgBox.appendChild(h('div', 'tp-hint', 'Картинка хранится только в вашем браузере и никуда не отправляется.'));
        panel.appendChild(els.imgBox);
 
        // блок градиента
        els.gradBox = h('div'); els.gradBox.style.marginTop = '10px';
        var gRow = h('div', 'tp-row');
        els.c1 = h('input', 'tp-color'); els.c1.type = 'color';
        els.c2 = h('input', 'tp-color'); els.c2.type = 'color';
        els.c1.addEventListener('input', function () { cfg.bgC1 = els.c1.value; save(); apply(); });
        els.c2.addEventListener('input', function () { cfg.bgC2 = els.c2.value; save(); apply(); });
        gRow.appendChild(els.c1); gRow.appendChild(h('i', 'fa-solid fa-arrow-right')); gRow.appendChild(els.c2);
        els.gradBox.appendChild(gRow);
        panel.appendChild(els.gradBox);
 
        // ползунки фона
        els.sliders = h('div');
        function slider(label, icon, key, min, max, step, unit) {
            var lab = h('div', 'tp-label', '<span><i class="fa-solid ' + icon + '"></i> ' + label + '</span><span class="tp-val"></span>');
            var r = h('input', 'tp-range'); r.type = 'range'; r.min = min; r.max = max; r.step = step;
            var val = lab.querySelector('.tp-val');
            r.addEventListener('input', function () {
                cfg[key] = Number(r.value); val.textContent = r.value + unit; apply();
            });
            r.addEventListener('change', save);
            els['r_' + key] = { r: r, val: val, unit: unit };
            return [lab, r];
        }
        slider('Затемнение фона', 'fa-circle-half-stroke', 'dim', 0, 90, 1, '%').forEach(function (n) { els.sliders.appendChild(n); });
        slider('Размытие фона', 'fa-droplet', 'blur', 0, 30, 1, 'px').forEach(function (n) { els.sliders.appendChild(n); });
        panel.appendChild(els.sliders);
 
        // стекло
        panel.appendChild(slider('Сила стекла', 'fa-glass-water', 'glass', 0, 30, 1, 'px')[0]);
        panel.appendChild(els['r_glass'].r);
 
        // производительность
        panel.appendChild(h('div', 'tp-label', '<span><i class="fa-solid fa-gauge-high"></i> Производительность</span>'));
        var fxSeg = h('div', 'tp-seg'); fxSeg.style.gridTemplateColumns = '1fr 1fr';
        [['full', 'Красиво'], ['lite', 'Лёгкий']].forEach(function (m) {
            var b = h('button', '', m[1]); b.type = 'button'; b.dataset.fx = m[0];
            b.addEventListener('click', function () { cfg.fx = m[0]; save(); apply(); });
            fxSeg.appendChild(b);
        });
        panel.appendChild(fxSeg); els.fxSeg = fxSeg;
        panel.appendChild(h('div', 'tp-hint', '«Лёгкий» отключает стекло и фоновые анимации — для слабых ПК и телефонов.'));
 
        // сброс
        var reset = h('button', 'tp-btn full', '<i class="fa-solid fa-arrow-rotate-left"></i> Сбросить всё оформление');
        reset.type = 'button'; reset.style.marginTop = '16px';
        reset.addEventListener('click', function () {
            for (var k in DEFAULTS) cfg[k] = DEFAULTS[k];
            try { localStorage.removeItem(KEY); } catch (e) {}
            apply();
        });
        panel.appendChild(reset);
 
        document.body.appendChild(fab);
        document.body.appendChild(panel);
 
        function toggle(force) {
            var open = (force !== undefined) ? force : !panel.classList.contains('open');
            panel.classList.toggle('open', open);
        }
        fab.addEventListener('click', function () { toggle(); });
        closeBtn.addEventListener('click', function () { toggle(false); });
        document.addEventListener('keydown', function (e) { if (e.key === 'Escape') toggle(false); });
        document.addEventListener('mousedown', function (e) {
            if (panel.classList.contains('open') && !panel.contains(e.target) && !fab.contains(e.target)) toggle(false);
        });
 
        syncUi();
    }
 
    function syncUi() {
        if (!panel) return;
        panel.querySelectorAll('.tp-theme').forEach(function (b) {
            b.classList.toggle('active', b.dataset.theme === cfg.theme);
        });
        els.seg.querySelectorAll('button').forEach(function (b) {
            b.classList.toggle('active', b.dataset.mode === cfg.bgMode);
        });
        els.fxSeg.querySelectorAll('button').forEach(function (b) {
            b.classList.toggle('active', b.dataset.fx === cfg.fx);
        });
        els.imgBox.style.display = cfg.bgMode === 'image' ? 'block' : 'none';
        els.gradBox.style.display = cfg.bgMode === 'gradient' ? 'block' : 'none';
        els.sliders.style.display = cfg.bgMode === 'none' ? 'none' : 'block';
        if (hexToRgb(cfg.accent)) els.accent.value = cfg.accent;
        els.c1.value = cfg.bgC1; els.c2.value = cfg.bgC2;
        if (cfg.bgImage && cfg.bgImage.indexOf('data:') !== 0) els.url.value = cfg.bgImage;
        ['dim', 'blur', 'glass'].forEach(function (k) {
            var o = els['r_' + k];
            if (o) { o.r.value = cfg[k]; o.val.textContent = cfg[k] + o.unit; }
        });
    }
 
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', build);
    } else {
        build();
    }
})();
 
