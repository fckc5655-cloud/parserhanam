/* ==========================================================================
   PARSER — theme.js  (v2)
   Темы, свой акцент, фон, плотность, лёгкий режим. Всё в localStorage.
   Подключается в <head> БЕЗ defer — тема применяется до отрисовки.
   ========================================================================== */
(function () {
    'use strict';

    var KEY = 'parserTheme_v2';
    var root = document.documentElement;

    var THEMES = [
        { id: 'indigo',   name: 'Indigo',   css: 'linear-gradient(135deg,#6366f1,#0ea5e9)' },
        { id: 'ocean',    name: 'Ocean',    css: 'linear-gradient(135deg,#0284c7,#22d3ee)' },
        { id: 'emerald',  name: 'Emerald',  css: 'linear-gradient(135deg,#059669,#84cc16)' },
        { id: 'amber',    name: 'Amber',    css: 'linear-gradient(135deg,#d97706,#ea580c)' },
        { id: 'rose',     name: 'Rose',     css: 'linear-gradient(135deg,#e11d48,#a855f7)' },
        { id: 'violet',   name: 'Violet',   css: 'linear-gradient(135deg,#8b5cf6,#ec4899)' },
        { id: 'mint',     name: 'Mint',     css: 'linear-gradient(135deg,#10b981,#38bdf8)' },
        { id: 'sunset',   name: 'Sunset',   css: 'linear-gradient(135deg,#fb7185,#fbbf24)' },
        { id: 'ice',      name: 'Ice',      css: 'linear-gradient(135deg,#38bdf8,#818cf8)' },
        { id: 'toxic',    name: 'Toxic',    css: 'linear-gradient(135deg,#a3e635,#22d3ee)' },
        { id: 'graphite', name: 'Graphite', css: 'linear-gradient(135deg,#94a3b8,#cbd5e1)' },
        { id: 'light',    name: 'Light',    css: 'linear-gradient(135deg,#f8fafc,#cbd5e1)' }
    ];

    var DEFAULTS = {
        theme: 'indigo',
        accent: '',
        bgMode: 'none',     // none | image | gradient
        bgImage: '',
        bgC1: '#1e1b4b',
        bgC2: '#0c4a6e',
        blur: 0,
        dim: 55,
        glass: 16,
        fx: 'full'
    };

    var cfg = load();

    function load() {
        var out = {}, saved = {};
        try { saved = JSON.parse(localStorage.getItem(KEY) || '{}') || {}; } catch (e) { saved = {}; }
        for (var k in DEFAULTS) out[k] = (saved[k] !== undefined) ? saved[k] : DEFAULTS[k];
        return out;
    }
    function save() {
        try { localStorage.setItem(KEY, JSON.stringify(cfg)); return true; } catch (e) { return false; }
    }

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
        if (/^https?:\/\//i.test(u) || /^data:image\/(jpeg|png|webp|gif|avif);base64,/i.test(u)) {
            return u.replace(/["'()\s]/g, function (c) { return encodeURIComponent(c); });
        }
        return '';
    }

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

        var rgb = hexToRgb(cfg.accent);
        if (rgb) {
            root.style.setProperty('--p-rgb', rgb.join(' '));
            root.style.setProperty('--p2-rgb', rgb.map(function (v) { return Math.min(255, Math.round(v * 0.55 + 60)); }).join(' '));
        } else {
            root.style.removeProperty('--p-rgb');
            root.style.removeProperty('--p2-rgb');
        }

        root.style.setProperty('--blur', (cfg.fx === 'lite' ? 0 : cfg.glass) + 'px');
        root.style.setProperty('--bg-blur', cfg.blur + 'px');
        root.style.setProperty('--bg-dim', String(cfg.dim / 100));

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

    apply();

    function fileToDataUrl(file, cb) {
        if (!file || !/^image\//.test(file.type)) { cb(null); return; }
        var reader = new FileReader();
        reader.onload = function () {
            var img = new Image();
            img.onload = function () {
                var max = 1920;
                var scale = Math.min(1, max / Math.max(img.width, img.height));
                var c = document.createElement('canvas');
                c.width = Math.round(img.width * scale);
                c.height = Math.round(img.height * scale);
                c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
                cb(c.toDataURL('image/jpeg', 0.8));
            };
            img.onerror = function () { cb(null); };
            img.src = reader.result;
        };
        reader.onerror = function () { cb(null); };
        reader.readAsDataURL(file);
    }

    /* ---------- UI ---------- */
    var panel, fab, els = {};

    function h(tag, cls, html) {
        var e = document.createElement(tag);
        if (cls) e.className = cls;
        if (html !== undefined) e.innerHTML = html;
        return e;
    }
    function icon(name, cls) {
        var t = window.PIcon ? window.PIcon(name, cls) : '';
        var span = h('span');
        span.innerHTML = t;
        return span.firstChild || span;
    }
    function notify(msg, type) {
        var wrap = document.getElementById('toastWrap');
        if (!wrap) return;
        var el = h('div', 'toast ' + (type || 'ok'));
        el.appendChild(icon(type === 'err' ? 'alert' : 'check'));
        var span = h('span'); span.textContent = msg;
        el.appendChild(span);
        wrap.appendChild(el);
        setTimeout(function () { el.remove(); }, 3200);
    }

    function build() {
        ensureBgEl();
        apply();

        fab = h('button', 'theme-fab');
        fab.type = 'button';
        fab.title = 'Оформление';
        fab.setAttribute('aria-label', 'Настройки оформления');
        fab.appendChild(icon('palette'));

        panel = h('div', 'theme-panel');
        panel.setAttribute('role', 'dialog');
        panel.setAttribute('aria-label', 'Настройки оформления');

        var title = h('div', 'tp-title');
        title.appendChild(icon('sparkle'));
        title.appendChild(h('span', '', 'Оформление'));
        var closeBtn = h('button');
        closeBtn.type = 'button';
        closeBtn.setAttribute('aria-label', 'Закрыть');
        closeBtn.appendChild(icon('x'));
        title.appendChild(closeBtn);
        panel.appendChild(title);

        /* темы */
        var lbl = h('div', 'tp-label');
        lbl.appendChild(h('span', '', 'Тема'));
        panel.appendChild(lbl);
        var themesBox = h('div', 'tp-themes');
        THEMES.forEach(function (t) {
            var b = h('button', 'tp-theme');
            b.type = 'button';
            b.dataset.theme = t.id;
            var sw = h('span', 'tp-swatch');
            sw.style.background = t.css;
            b.appendChild(sw);
            b.appendChild(h('span', '', t.name));
            b.addEventListener('click', function () {
                cfg.theme = t.id; cfg.accent = ''; save(); apply();
            });
            themesBox.appendChild(b);
        });
        panel.appendChild(themesBox);

        /* акцент */
        var lbl2 = h('div', 'tp-label');
        lbl2.appendChild(h('span', '', 'Свой акцент'));
        panel.appendChild(lbl2);
        var accRow = h('div', 'tp-row');
        els.accent = h('input', 'tp-color');
        els.accent.type = 'color';
        els.accent.value = '#6366f1';
        var accReset = h('button', 'tp-btn');
        accReset.type = 'button';
        accReset.appendChild(icon('reset'));
        accReset.appendChild(h('span', '', 'Сброс'));
        els.accent.addEventListener('input', function () { cfg.accent = els.accent.value; save(); apply(); });
        accReset.addEventListener('click', function () { cfg.accent = ''; save(); apply(); });
        accRow.appendChild(els.accent); accRow.appendChild(accReset);
        panel.appendChild(accRow);

        /* фон */
        var lbl3 = h('div', 'tp-label');
        lbl3.appendChild(h('span', '', 'Фон'));
        panel.appendChild(lbl3);
        var seg = h('div', 'tp-seg');
        [['none', 'Стандарт'], ['image', 'Фото'], ['gradient', 'Градиент']].forEach(function (m) {
            var b = h('button', '', m[1]); b.type = 'button'; b.dataset.mode = m[0];
            b.addEventListener('click', function () { cfg.bgMode = m[0]; save(); apply(); });
            seg.appendChild(b);
        });
        panel.appendChild(seg);
        els.seg = seg;

        els.imgBox = h('div');
        var urlRow = h('div', 'tp-row'); urlRow.style.marginTop = '10px';
        els.urlInput = h('input', 'tp-input'); els.urlInput.type = 'url';
        els.urlInput.placeholder = 'Ссылка https://...';
        var urlBtn = h('button', 'tp-btn'); urlBtn.type = 'button'; urlBtn.title = 'Применить ссылку';
        urlBtn.appendChild(icon('link'));
        urlBtn.addEventListener('click', function () {
            var u = safeUrl(els.urlInput.value);
            if (!u) { notify('Нужна ссылка вида https://...', 'err'); return; }
            cfg.bgImage = els.urlInput.value.trim(); cfg.bgMode = 'image'; save(); apply();
        });
        urlRow.appendChild(els.urlInput); urlRow.appendChild(urlBtn);

        els.file = h('input'); els.file.type = 'file'; els.file.accept = 'image/*'; els.file.style.display = 'none';
        var fileBtn = h('button', 'tp-btn full'); fileBtn.type = 'button'; fileBtn.style.marginTop = '8px';
        fileBtn.appendChild(icon('upload'));
        fileBtn.appendChild(h('span', '', 'Загрузить с устройства'));
        fileBtn.addEventListener('click', function () { els.file.click(); });
        els.file.addEventListener('change', function () {
            var f = els.file.files && els.file.files[0];
            fileToDataUrl(f, function (data) {
                if (!data) { notify('Не удалось прочитать картинку', 'err'); return; }
                cfg.bgImage = data; cfg.bgMode = 'image';
                if (!save()) notify('Картинка большая — сохранится до перезагрузки', 'err');
                apply();
            });
            els.file.value = '';
        });
        els.imgBox.appendChild(urlRow); els.imgBox.appendChild(fileBtn); els.imgBox.appendChild(els.file);
        els.imgBox.appendChild(h('div', 'tp-hint', 'Картинка хранится только в браузере и никуда не отправляется.'));
        panel.appendChild(els.imgBox);

        els.gradBox = h('div'); els.gradBox.style.marginTop = '10px';
        var gRow = h('div', 'tp-row');
        els.c1 = h('input', 'tp-color'); els.c1.type = 'color';
        els.c2 = h('input', 'tp-color'); els.c2.type = 'color';
        els.c1.addEventListener('input', function () { cfg.bgC1 = els.c1.value; save(); apply(); });
        els.c2.addEventListener('input', function () { cfg.bgC2 = els.c2.value; save(); apply(); });
        gRow.appendChild(els.c1);
        gRow.appendChild(icon('arrowRight'));
        gRow.appendChild(els.c2);
        els.gradBox.appendChild(gRow);
        panel.appendChild(els.gradBox);

        els.sliders = h('div');
        function slider(label, key, min, max, step, unit) {
            var lab = h('div', 'tp-label');
            var s = h('span'); s.appendChild(h('span', '', label));
            var val = h('span', 'tp-val');
            lab.appendChild(s); lab.appendChild(val);
            var r = h('input', 'tp-range');
            r.type = 'range'; r.min = min; r.max = max; r.step = step;
            r.addEventListener('input', function () { cfg[key] = Number(r.value); val.textContent = r.value + unit; apply(); });
            r.addEventListener('change', save);
            els['r_' + key] = { r: r, val: val, unit: unit };
            return [lab, r];
        }
        slider('Затемнение фона', 'dim', 0, 90, 1, '%').forEach(function (n) { els.sliders.appendChild(n); });
        slider('Размытие фона', 'blur', 0, 30, 1, 'px').forEach(function (n) { els.sliders.appendChild(n); });
        panel.appendChild(els.sliders);

        var g = slider('Стекло', 'glass', 0, 30, 1, 'px');
        panel.appendChild(g[0]);
        panel.appendChild(g[1]);

        /* производительность */
        var lbl4 = h('div', 'tp-label');
        lbl4.appendChild(h('span', '', 'Производительность'));
        panel.appendChild(lbl4);
        var fxSeg = h('div', 'tp-seg'); fxSeg.style.gridTemplateColumns = '1fr 1fr';
        [['full', 'Красиво'], ['lite', 'Лёгкий']].forEach(function (m) {
            var b = h('button', '', m[1]); b.type = 'button'; b.dataset.fx = m[0];
            b.addEventListener('click', function () { cfg.fx = m[0]; save(); apply(); });
            fxSeg.appendChild(b);
        });
        panel.appendChild(fxSeg); els.fxSeg = fxSeg;
        panel.appendChild(h('div', 'tp-hint', '«Лёгкий» отключает стекло и фоновые анимации — для слабых ПК и телефонов.'));

        var reset = h('button', 'tp-btn full'); reset.type = 'button'; reset.style.marginTop = '16px';
        reset.appendChild(icon('reset'));
        reset.appendChild(h('span', '', 'Сбросить оформление'));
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
        /* доступ снаружи: своя кнопка в интерфейсе */
        window.PT = { open: function () { toggle(true); }, close: function () { toggle(false); }, toggle: toggle };
        if (window.PT_OPEN_ON_START) toggle(true);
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
        if (cfg.bgImage && cfg.bgImage.indexOf('data:') !== 0) els.urlInput.value = cfg.bgImage;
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
