/* ==========================================================================
   PARSER — icons.js
   Собственный набор SVG-иконок (контур, 24×24, currentColor).
   Никаких дефолтных эмодзи и внешних иконочных CDN.
   Использование в разметке:  <i data-ico="key"></i>
   Из JS:                     PIcon('key', 'ico ico-sm') -> строка SVG
   ========================================================================== */
(function () {
    'use strict';

    var P = {
        radar:      '<path d="M12 12 5 5"/><path d="M12 3a9 9 0 1 0 9 9"/><path d="M12 7a5 5 0 1 0 5 5"/><circle cx="12" cy="12" r="1.4"/>',
        play:       '<path d="M7 4.5v15l13-7.5z"/>',
        sliders:    '<path d="M4 7h10M18 7h2M4 17h4M12 17h8"/><circle cx="16" cy="7" r="2.2"/><circle cx="10" cy="17" r="2.2"/>',
        filter:     '<path d="M3 5h18l-7 8v6l-4 2v-8z"/>',
        key:        '<circle cx="8" cy="15" r="4"/><path d="M10.8 12.2 20 3M17 6l2.5 2.5M14.5 8.5 17 11"/>',
        chart:      '<path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/>',
        users:      '<circle cx="9" cy="8" r="3.4"/><path d="M2.5 20a6.5 6.5 0 0 1 13 0"/><path d="M16.5 5.2a3.4 3.4 0 0 1 0 5.6M18 20a6.6 6.6 0 0 0-1.6-4.3"/>',
        user:       '<circle cx="12" cy="8" r="3.6"/><path d="M4.5 20a7.5 7.5 0 0 1 15 0"/>',
        shield:     '<path d="M12 3 5 6v5.5c0 4.4 3 8 7 9.5 4-1.5 7-5.1 7-9.5V6z"/><path d="m9 12 2.2 2.2L15.5 10"/>',
        lock:       '<rect x="4.5" y="10.5" width="15" height="10" rx="2.4"/><path d="M8 10.5V7.8a4 4 0 0 1 8 0v2.7"/>',
        login:      '<path d="M14 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4"/><path d="M10 16l4-4-4-4M14 12H3"/>',
        logout:     '<path d="M10 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h4"/><path d="M16 16l4-4-4-4M20 12H9"/>',
        plus:       '<path d="M12 5v14M5 12h14"/>',
        x:          '<path d="M6 6l12 12M18 6 6 18"/>',
        trash:      '<path d="M4 7h16M9 7V4.5h6V7M6.5 7l1 13h9l1-13"/>',
        copy:       '<rect x="9" y="9" width="12" height="12" rx="2.4"/><path d="M15 5.5A2.5 2.5 0 0 0 12.5 3h-6A3.5 3.5 0 0 0 3 6.5v6A2.5 2.5 0 0 0 5.5 15"/>',
        download:   '<path d="M12 3v12M7.5 10.5 12 15l4.5-4.5"/><path d="M4 20h16"/>',
        upload:     '<path d="M12 16V4M7.5 8.5 12 4l4.5 4.5"/><path d="M4 20h16"/>',
        refresh:    '<path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 4v7h-7"/>',
        check:      '<path d="m4.5 12.5 5 5 10-11"/>',
        checkAll:   '<path d="m2 12 4 4 7-8"/><path d="m10 16 1 1 10-11"/>',
        alert:      '<path d="M12 4 2.5 20h19z"/><path d="M12 10v4.5M12 17.2v.2"/>',
        info:       '<circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.8v.2"/>',
        eye:        '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/>',
        eyeOff:     '<path d="M4 4l16 16"/><path d="M9.9 5.9A9.6 9.6 0 0 1 12 5.5c6 0 9.5 6.5 9.5 6.5a17 17 0 0 1-2.8 3.6"/><path d="M6.3 8.3A17 17 0 0 0 2.5 12S6 18.5 12 18.5a9.4 9.4 0 0 0 3.2-.55"/><path d="M10 10a2.8 2.8 0 0 0 4 4"/>',
        settings:   '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-2.9 1.2 2 2 0 1 1-4 0 1.7 1.7 0 0 0-2.9-1.2l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1A1.7 1.7 0 0 0 3 15a2 2 0 1 1 0-4 1.7 1.7 0 0 0 1.2-2.9l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1A1.7 1.7 0 0 0 10 4.1a2 2 0 1 1 4 0 1.7 1.7 0 0 0 2.9 1.2l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1A1.7 1.7 0 0 0 21 11a2 2 0 1 1 0 4z"/>',
        palette:    '<path d="M12 3a9 9 0 1 0 0 18c1.2 0 1.8-.8 1.8-1.8 0-.6-.3-1-.6-1.4-.3-.4-.6-.8-.6-1.3 0-1 .8-1.8 1.8-1.8H16a5 5 0 0 0 5-5c0-3.9-4-6.7-9-6.7z"/><circle cx="7.5" cy="11" r="1"/><circle cx="11" cy="7.5" r="1"/><circle cx="15.5" cy="9" r="1"/>',
        sparkle:    '<path d="M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8z"/><path d="M18.5 16.5l.8 2.2 2.2.8-2.2.8-.8 2.2-.8-2.2-2.2-.8 2.2-.8z"/>',
        reset:      '<path d="M4 4v6h6"/><path d="M4.5 13a7.5 7.5 0 1 0 2-6.4L4 10"/>',
        link:       '<path d="M10.5 13.5a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1.4 1.4"/><path d="M13.5 10.5a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1.4-1.4"/>',
        arrowRight: '<path d="M4 12h15M14 7l5 5-5 5"/>',
        chevron:    '<path d="m6 9 6 6 6-6"/>',
        server:     '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>',
        globe:      '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a15 15 0 0 1 0 18M12 3a15 15 0 0 0 0 18"/>',
        ip:         '<path d="M4 6h16v12H4z"/><path d="M8 10h.01M12 10h.01M16 10h.01M8 14h8"/>',
        clock:      '<circle cx="12" cy="12" r="9"/><path d="M12 7.5V12l3 2"/>',
        calendar:   '<rect x="3.5" y="5" width="17" height="16" rx="2.4"/><path d="M8 3v4M16 3v4M3.5 10h17"/>',
        hash:       '<path d="M9 3 7 21M17 3l-2 18M3.5 9h17M3 15h17"/>',
        id:         '<rect x="2.5" y="5" width="19" height="14" rx="2.4"/><circle cx="8.5" cy="11.5" r="2"/><path d="M5.5 16.5a3.5 3.5 0 0 1 6 0M14 10h4M14 14h4"/>',
        search:     '<circle cx="11" cy="11" r="6.5"/><path d="m20 20-4.2-4.2"/>',
        folder:     '<path d="M3.5 7.5A2.5 2.5 0 0 1 6 5h3.6l2 2.5H18a2.5 2.5 0 0 1 2.5 2.5v7A2.5 2.5 0 0 1 18 19.5H6A2.5 2.5 0 0 1 3.5 17z"/>',
        list:       '<path d="M8 6h13M8 12h13M8 18h13M3.5 6h.01M3.5 12h.01M3.5 18h.01"/>',
        ban:        '<circle cx="12" cy="12" r="9"/><path d="m5.6 5.6 12.8 12.8"/>',
        userCheck:  '<circle cx="9" cy="8" r="3.4"/><path d="M2.5 20a6.5 6.5 0 0 1 13 0"/><path d="m16.5 12 2 2 4-4"/>',
        zap:        '<path d="M13 2 4 14h6l-1 8 9-12h-6z"/>',
        terminal:   '<rect x="2.5" y="4" width="19" height="16" rx="2.4"/><path d="m7 9 3 3-3 3M13 15h4"/>',
        crown:      '<path d="M3 8l4 4 5-7 5 7 4-4-2 11H5z"/>',
        fingerprint:'<path d="M12 3.5a8.5 8.5 0 0 0-8.5 8.5v2"/><path d="M12 7a5 5 0 0 0-5 5v3.5"/><path d="M12 10.5a1.5 1.5 0 0 0-1.5 1.5v6"/><path d="M14 20.5V13a2 2 0 0 1 4 0v3"/><path d="M20.5 12a8.5 8.5 0 0 0-4-7.2"/>',
        more:       '<circle cx="5" cy="12" r="1.4"/><circle cx="12" cy="12" r="1.4"/><circle cx="19" cy="12" r="1.4"/>'
    };

    function svg(name, cls) {
        var body = P[name] || P.info;
        return '<svg class="' + (cls || 'ico') + '" viewBox="0 0 24 24" aria-hidden="true" focusable="false">' + body + '</svg>';
    }

    window.PIcon = svg;

    function hydrate(scope) {
        var nodes = (scope || document).querySelectorAll('[data-ico]');
        for (var i = 0; i < nodes.length; i++) {
            var el = nodes[i];
            var name = el.getAttribute('data-ico');
            var cls = el.getAttribute('data-ico-class') || 'ico';
            if (el.dataset.icoDone === '1') continue;
            el.innerHTML = svg(name, cls);
            el.dataset.icoDone = '1';
        }
    }
    window.PIcons = hydrate;

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', function () { hydrate(); });
    } else {
        hydrate();
    }
})();
