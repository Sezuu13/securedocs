/**
 * SecureDocs - Pre-Paint Theme Initializer
 * Loaded synchronously in <head> (CSP script-src 'self' compliant, zero inline scripts).
 * Reads localStorage, falls back to server-provided data-theme or prefers-color-scheme.
 */
(function () {
    'use strict';
    var theme = null;
    try {
        theme = window.localStorage.getItem('securedocs_theme');
    } catch (_e) {
        theme = null;
    }
    if (theme !== 'dark' && theme !== 'light') {
        var serverTheme = document.documentElement.getAttribute('data-theme');
        if (serverTheme === 'dark' || serverTheme === 'light') {
            theme = serverTheme;
        } else if (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) {
            theme = 'dark';
        } else {
            theme = 'light';
        }
    }
    document.documentElement.setAttribute('data-theme', theme);
})();
