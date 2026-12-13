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
        repeat:     '<path d="M4 9a5 5 0 0 1 5-5h9"/><path d="m15 1.5 3 2.5-3 2.5"/><path d="M20 15a5 5 0 0 1-5 5H6"/><path d="m9 22.5-3-2.5 3-2.5"/>',
        steps:      '<path d="M3 20h4v-5h5V9h5V4h4"/>',
        pulse:      '<path d="M2 12h4l2.5-7 3.5 14 3-7h7"/>',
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
        more:       '<circle cx="5" cy="12" r="1.4"/><circle cx="12" cy="12" r="1.4"/><circle cx="19" cy="12" r="1.4"/>',
        /* --- доп. набор --- */
        ban:        '<circle cx="12" cy="12" r="9"/><path d="m5.6 5.6 12.8 12.8"/>',
        userBan:    '<circle cx="9" cy="8" r="3.4"/><path d="M2.5 20a6.5 6.5 0 0 1 13 0"/><circle cx="18" cy="17" r="4"/><path d="m15.4 14.4 5.2 5.2"/>',
        userPlus:   '<circle cx="9" cy="8" r="3.4"/><path d="M2.5 20a6.5 6.5 0 0 1 13 0"/><path d="M18 8v6M15 11h6"/>',
        userMinus:  '<circle cx="9" cy="8" r="3.4"/><path d="M2.5 20a6.5 6.5 0 0 1 13 0"/><path d="M15 11h6"/>',
        trendingUp: '<path d="m3 17 6-6 4 4 8-8"/><path d="M15 7h6v6"/>',
        trendingDown:'<path d="m3 7 6 6 4-4 8 8"/><path d="M15 17h6v-6"/>',
        activity:   '<path d="M3 12h4l3 8 4-16 3 8h4"/>',
        wave:       '<path d="M2 14c2.5 0 2.5-4 5-4s2.5 4 5 4 2.5-4 5-4 2.5 4 5 4"/><path d="M2 20c2.5 0 2.5-4 5-4s2.5 4 5 4 2.5-4 5-4 2.5 4 5 4" opacity=".45"/>',
        gauge:      '<path d="M4 18a8 8 0 1 1 16 0"/><path d="M12 18l4-5"/><circle cx="12" cy="18" r="1.4"/>',
        timer:      '<circle cx="12" cy="13" r="8"/><path d="M12 9v4l2.5 2M9 2h6"/>',
        target:     '<circle cx="12" cy="12" r="8.5"/><circle cx="12" cy="12" r="4.5"/><circle cx="12" cy="12" r="1"/>',
        flame:      '<path d="M12 3c3 4 5 6 5 9a5 5 0 0 1-10 0c0-1.5.6-2.7 1.6-4 .4 1.4 1.2 2 2.4 2.4C11 8 11 5.5 12 3z"/>',
        star:       '<path d="m12 3.5 2.6 5.6 6 .8-4.4 4.2 1.1 6-5.3-3-5.3 3 1.1-6L3.4 9.9l6-.8z"/>',
        bell:       '<path d="M18 15V10a6 6 0 1 0-12 0v5l-2 3h16z"/><path d="M9.5 21h5"/>',
        bellOff:    '<path d="M18 15V10a6 6 0 0 0-9.3-5"/><path d="M6 8.5V15l-2 3h13"/><path d="M9.5 21h5M3 3l18 18"/>',
        download2:  '<path d="M12 3v11M7.5 9.5 12 14l4.5-4.5"/><path d="M4 17v3h16v-3"/>',
        file:       '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/>',
        fileText:   '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5M9 13h6M9 17h4"/>',
        table:      '<rect x="3" y="4.5" width="18" height="15" rx="2"/><path d="M3 9.5h18M3 14.5h18M9 4.5v15"/>',
        history:    '<path d="M3.5 12a8.5 8.5 0 1 0 2.6-6.1"/><path d="M3.5 4.5V9H8"/><path d="M12 8v4.5l3 1.8"/>',
        arrowUp:    '<path d="M12 20V5M6.5 10.5 12 5l5.5 5.5"/>',
        arrowDown:  '<path d="M12 4v15M6.5 13.5 12 19l5.5-5.5"/>',
        arrowsUpDown:'<path d="M8 4v16M4.5 16.5 8 20l3.5-3.5"/><path d="M16 20V4M12.5 7.5 16 4l3.5 3.5"/>',
        minus:      '<path d="M5 12h14"/>',
        plusCircle: '<circle cx="12" cy="12" r="9"/><path d="M12 8v8M8 12h8"/>',
        minusCircle:'<circle cx="12" cy="12" r="9"/><path d="M8 12h8"/>',
        door:       '<path d="M14 3H7v18h7"/><path d="M11 12h9M17 8.5 20.5 12 17 15.5"/>',
        doorOpen:   '<path d="M13 3H6v18h7"/><path d="M13 3l6 3v12l-6 3"/><path d="M16 12h.01"/>',
        hand:       '<path d="M8 12V6.5a1.8 1.8 0 0 1 3.6 0V11M11.6 11V5.2a1.8 1.8 0 0 1 3.6 0V11M15.2 11V7.4a1.8 1.8 0 0 1 3.6 0V15a6 6 0 0 1-6 6h-1.2a5 5 0 0 1-3.9-1.9L4.4 14a1.9 1.9 0 0 1 2.9-2.4L8 13"/>',
        mic:        '<rect x="9" y="3" width="6" height="11" rx="3"/><path d="M5.5 11.5a6.5 6.5 0 0 0 13 0M12 18v3M9 21h6"/>',
        headphones: '<path d="M4 15v-3a8 8 0 0 1 16 0v3"/><rect x="2.5" y="14" width="4.5" height="7" rx="2"/><rect x="17" y="14" width="4.5" height="7" rx="2"/>',
        grid:       '<rect x="3.5" y="3.5" width="7" height="7" rx="1.8"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.8"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.8"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.8"/>',
        layers:     '<path d="m12 3 9 5-9 5-9-5z"/><path d="m3 13 9 5 9-5"/><path d="m3 17.5 9 5 9-5" opacity=".5"/>',
        external:   '<path d="M14 4h6v6"/><path d="M20 4 11 13"/><path d="M18 14v4a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4"/>',
        filter2:    '<path d="M4 6h16M7 12h10M10 18h4"/>',
        sort:       '<path d="M7 4v16M3.5 16.5 7 20l3.5-3.5"/><path d="M13 7h8M13 12h6M13 17h4"/>',
        copy2:      '<rect x="8" y="8" width="13" height="13" rx="2.4"/><path d="M16 4.5A2.5 2.5 0 0 0 13.5 2H5.5A3.5 3.5 0 0 0 2 5.5v8A2.5 2.5 0 0 0 4.5 16"/>',
        sun:        '<circle cx="12" cy="12" r="4"/><path d="M12 2v2.5M12 19.5V22M2 12h2.5M19.5 12H22M4.9 4.9l1.8 1.8M17.3 17.3l1.8 1.8M19.1 4.9l-1.8 1.8M6.7 17.3l-1.8 1.8"/>',
        moon:       '<path d="M20 14.5A8.5 8.5 0 0 1 9.5 4 8.5 8.5 0 1 0 20 14.5z"/>',
        contrast:   '<circle cx="12" cy="12" r="9"/><path d="M12 3a9 9 0 0 1 0 18z" fill="currentColor" stroke="none"/>',
        wifi:       '<path d="M2.5 9a14 14 0 0 1 19 0M5.5 12.5a10 10 0 0 1 13 0M8.5 16a6 6 0 0 1 7 0"/><circle cx="12" cy="19.5" r="1"/>',
        cpu:        '<rect x="6" y="6" width="12" height="12" rx="2.4"/><rect x="9.5" y="9.5" width="5" height="5" rx="1"/><path d="M9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3"/>',
        database:   '<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
        bug:        '<rect x="7" y="7" width="10" height="13" rx="5"/><path d="M9 7V5.5a3 3 0 0 1 6 0V7M3 11h4M17 11h4M3 16h4M17 16h4M9 20l-1.5 2M15 20l1.5 2"/>',
        rocket:     '<path d="M13.5 3c3.5 0 6 2.5 6 6 0 5-4 8-7 10l-2-2-2-2C10.5 12 10 8 13.5 3z"/><circle cx="14.5" cy="8.5" r="1.8"/><path d="M8.5 15.5 4 20l1 1 4.5-4.5"/>',
        award:      '<circle cx="12" cy="9" r="5.5"/><path d="m8.5 13.5-1 7.5L12 18l4.5 3-1-7.5"/>',
        bookmark:   '<path d="M6 3h12v18l-6-4.5L6 21z"/>',
        tag:        '<path d="M20.5 13.5 13 21l-9-9 7.5-7.5H19a1.5 1.5 0 0 1 1.5 1.5z"/><circle cx="16" cy="8" r="1.4"/>',
        link2:      '<path d="M9 15l6-6"/><path d="M11 6.5 12.5 5A4 4 0 0 1 19 11.5L17.5 13"/><path d="M13 17.5 11.5 19A4 4 0 0 1 5 12.5L6.5 11"/>',
        qr:         '<rect x="3.5" y="3.5" width="6" height="6" rx="1.4"/><rect x="14.5" y="3.5" width="6" height="6" rx="1.4"/><rect x="3.5" y="14.5" width="6" height="6" rx="1.4"/><path d="M14.5 14.5h3v3h-3zM20.5 14.5v6h-3"/>',
        pause:      '<rect x="7" y="4.5" width="3.5" height="15" rx="1.2"/><rect x="13.5" y="4.5" width="3.5" height="15" rx="1.2"/>',
        stop:       '<rect x="5.5" y="5.5" width="13" height="13" rx="2.4"/>',
        rewind:     '<path d="M11 6 4 12l7 6z"/><path d="M20 6l-7 6 7 6z"/>',
        forward:    '<path d="m13 6 7 6-7 6z"/><path d="M4 6l7 6-7 6z"/>',
        percent:    '<path d="M19 5 5 19"/><circle cx="7.5" cy="7.5" r="2.5"/><circle cx="16.5" cy="16.5" r="2.5"/>',
        listOrdered:'<path d="M10 6h11M10 12h11M10 18h11"/><path d="M4 5h1v4M3.5 9H6M3.5 14.5c0-1 2-1 2 0 0 1.5-2 1.5-2 3.5h2.5"/>',
        toggle:     '<rect x="2.5" y="6" width="19" height="12" rx="6"/><circle cx="16" cy="12" r="3.4" fill="currentColor" stroke="none"/>',
        key2:       '<circle cx="7.5" cy="15.5" r="3.5"/><path d="m10 13 8.5-8.5M15 8l3 3M12.5 10.5 15 13"/>',
        globe2:     '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3c2.5 2.5 3.8 5.6 3.8 9S14.5 18.5 12 21c-2.5-2.5-3.8-5.6-3.8-9S9.5 5.5 12 3z"/>',
        shieldCheck:'<path d="M12 3 5 6v5.5c0 4.4 3 8 7 9.5 4-1.5 7-5.1 7-9.5V6z"/><path d="m9 11.8 2.2 2.2 4.3-4.5"/>',
        shieldOff:  '<path d="M12 3 5 6v5.5c0 4.4 3 8 7 9.5 4-1.5 7-5.1 7-9.5V6z"/><path d="m9.5 9.5 5 5M14.5 9.5l-5 5"/>',
        skull:      '<path d="M5 11a7 7 0 1 1 14 0v3l-1.5 1.5V19a1 1 0 0 1-1 1h-9a1 1 0 0 1-1-1v-3.5L5 14z"/><circle cx="9.5" cy="11" r="1.4"/><circle cx="14.5" cy="11" r="1.4"/>',
        sparkles:   '<path d="M12 3.5 13.4 8 18 9.4 13.4 10.8 12 15.3 10.6 10.8 6 9.4 10.6 8z"/><path d="M18.5 15l.7 2 2 .7-2 .7-.7 2-.7-2-2-.7 2-.7zM5.5 15.5l.5 1.4 1.4.5-1.4.5-.5 1.4-.5-1.4L3.6 18l1.4-.5z"/>',
        wand:       '<path d="M4 20 15 9"/><path d="M14 4.5 15.5 3M19 8l1.5-1.5M17.5 6 19 4.5"/><path d="m12.5 6.5 5 5"/>',
        layout:     '<rect x="3" y="3.5" width="18" height="17" rx="2.4"/><path d="M3 9h18M9 9v11.5"/>',
        sidebar:    '<rect x="3" y="3.5" width="18" height="17" rx="2.4"/><path d="M9 3.5v17"/>',
        maximize:   '<path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5"/>',
        minimize:   '<path d="M9 4v5H4M15 4v5h5M9 20v-5H4M15 20v-5h5"/>',
        compass:    '<circle cx="12" cy="12" r="9"/><path d="m15.5 8.5-2 5-5 2 2-5z"/>',
        map:        '<path d="m9 4 6 2 6-2v14l-6 2-6-2-6 2V6z"/><path d="M9 4v14M15 6v14"/>',
        flag:       '<path d="M5 21V4h9l-1 3h6l-2 4 2 4h-6l-1-3H5"/>',
        mail:       '<rect x="3" y="5" width="18" height="14" rx="2.4"/><path d="m4 7 8 6 8-6"/>',
        phone:      '<rect x="7" y="2.5" width="10" height="19" rx="2.4"/><path d="M11 18.5h2"/>',
        terminal2:  '<path d="m4 7 4 5-4 5M12 17h8"/>',
        code:       '<path d="m8 8-4 4 4 4M16 8l4 4-4 4M13.5 5l-3 14"/>',
        server2:    '<rect x="3" y="3.5" width="18" height="7" rx="2"/><rect x="3" y="13.5" width="18" height="7" rx="2"/><path d="M7 7h.01M7 17h.01M11 7h5M11 17h5"/>',
        power:      '<path d="M12 3v9"/><path d="M6.5 6.5a8 8 0 1 0 11 0"/>',
        archive:    '<rect x="3" y="4" width="18" height="5" rx="1.6"/><path d="M5 9v9a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V9"/><path d="M10 13h4"/>',
        eyedropper: '<path d="m14 6 4 4M16.5 3.5a2.1 2.1 0 0 1 3 3L16 10l-2-2z"/><path d="M14 8 5 17v2h2l9-9"/>',
        image:      '<rect x="3" y="4.5" width="18" height="15" rx="2.4"/><circle cx="8.5" cy="10" r="1.6"/><path d="m4 17 5-5 4 4 3-3 4 4"/>',
        play2:      '<circle cx="12" cy="12" r="9"/><path d="M10 8.5v7l5.5-3.5z"/>'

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
