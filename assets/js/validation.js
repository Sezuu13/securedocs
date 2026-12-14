/**
 * SecureDocs - Client-Side Validation & UI Interactivity (Vanilla JS)
 * 100% CSP-compliant (zero inline event handlers or eval).
 */

(function () {
    'use strict';

    const DEFAULT_ALLOWED_EXTENSIONS = [
        'pdf', 'doc', 'docx', 'odt', 'rtf', 'txt', 'md', 'log',
        'xlsx', 'xls', 'ods', 'csv', 'tsv', 'json',
        'pptx', 'ppt', 'odp',
        'png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'tif', 'tiff',
        'zip', '7z', 'rar', 'gz', 'tar', 'msg',
    ];
    const MAX_FILE_BYTES = 10 * 1024 * 1024; // 10 MB

    /**
     * Shows a subtle ephemeral toast notification.
     */
    function showToast(message) {
        const container = document.getElementById('toastContainer');
        if (!container) return;
        const el = document.createElement('div');
        el.className = 'toast';
        el.textContent = message;
        container.appendChild(el);
        setTimeout(() => el.remove(), 2600);
    }

    /**
     * Formats seconds into MM:SS.
     */
    function formatClock(totalSeconds) {
        const s = Math.max(0, Math.floor(totalSeconds));
        const mm = String(Math.floor(s / 60)).padStart(2, '0');
        const ss = String(s % 60).padStart(2, '0');
        return `${mm}:${ss}`;
    }

    /**
     * Mobile sidebar toggle.
     */
    function initMobileSidebar() {
        const btn = document.getElementById('mobileMenuBtn');
        const sidebar = document.getElementById('sidebar');
        if (!btn || !sidebar) return;

        btn.addEventListener('click', () => {
            sidebar.classList.toggle('is-open');
        });

        document.addEventListener('click', (ev) => {
            if (
                sidebar.classList.contains('is-open') &&
                !sidebar.contains(ev.target) &&
                !btn.contains(ev.target)
            ) {
                sidebar.classList.remove('is-open');
            }
        });
    }

    /**
     * Dismissible flash alert buttons.
     */
    function initDismissibleAlerts() {
        document.querySelectorAll('[data-dismiss-alert]').forEach((btn) => {
            btn.addEventListener('click', () => {
                const alert = btn.closest('.alert');
                if (alert) alert.remove();
            });
        });
    }

    /**
     * Confirmation prompts for destructive forms via data-confirm attribute.
     */
    function initConfirmForms() {
        document.querySelectorAll('form[data-confirm]').forEach((form) => {
            form.addEventListener('submit', (ev) => {
                const msg = form.getAttribute('data-confirm') || 'Are you sure you want to proceed?';
                if (!window.confirm(msg)) {
                    ev.preventDefault();
                }
            });
        });
    }

    /**
     * Print report button binding.
     */
    function initPrintButtons() {
        document.querySelectorAll('[data-print-page]').forEach((btn) => {
            btn.addEventListener('click', () => window.print());
        });
    }

    /**
     * Copy SHA-256 hash buttons.
     */
    function initCopyButtons() {
        document.querySelectorAll('[data-copy-text]').forEach((btn) => {
            btn.addEventListener('click', () => {
                const val = btn.getAttribute('data-copy-text') || '';
                if (!val) return;
                if (navigator.clipboard && navigator.clipboard.writeText) {
                    navigator.clipboard.writeText(val).then(() => {
                        showToast('SHA-256 hash copied to clipboard.');
                    }).catch(() => fallbackCopy(val));
                } else {
                    fallbackCopy(val);
                }
            });
        });
    }

    function fallbackCopy(text) {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        try {
            document.execCommand('copy');
            showToast('Copied to clipboard.');
        } catch (err) {
            showToast('Copy failed — please select manually.');
        }
        ta.remove();
    }

    /**
     * File upload drag-and-drop & client-side pre-validation.
     * Note: Server-side validation (finfo_file + magic bytes) always runs authoritatively.
     */
    function initFileUploadValidation() {
        document.querySelectorAll('input[type="file"][data-validate-upload]').forEach((input) => {
            const dropzone = input.closest('[data-dropzone]');
            const nameDisplay = dropzone ? dropzone.querySelector('[data-file-name]') : null;
            const errorDisplay = dropzone ? dropzone.querySelector('[data-file-error]') : null;

            const rawAllowed = (input.getAttribute('data-allowed-extensions') || '').trim();
            const allowedExts = rawAllowed
                ? rawAllowed.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean)
                : DEFAULT_ALLOWED_EXTENSIONS;

            function validateSelectedFile(file) {
                if (errorDisplay) errorDisplay.textContent = '';
                if (nameDisplay) nameDisplay.textContent = '';
                input.classList.remove('is-invalid');

                if (!file) return true;

                const parts = file.name.toLowerCase().split('.');
                const ext = parts.length > 1 ? parts[parts.length - 1] : '';
                if (!allowedExts.includes(ext)) {
                    if (errorDisplay) {
                        errorDisplay.textContent = `Unsupported extension (.${ext || 'none'}). Allowed: documents, spreadsheets/CSV, presentations, text/JSON, images, and safe archives.`;
                    }
                    input.classList.add('is-invalid');
                    return false;
                }

                if (file.size > MAX_FILE_BYTES) {
                    const mb = (file.size / (1024 * 1024)).toFixed(2);
                    if (errorDisplay) {
                        errorDisplay.textContent = `File is ${mb} MB, exceeding the 10 MB maximum upload limit.`;
                    }
                    input.classList.add('is-invalid');
                    return false;
                }

                if (nameDisplay) {
                    const kb = (file.size / 1024).toFixed(1);
                    nameDisplay.textContent = `Selected: ${file.name} (${kb} KB)`;
                }
                return true;
            }

            input.addEventListener('change', () => {
                validateSelectedFile(input.files && input.files[0]);
            });

            if (dropzone) {
                ['dragenter', 'dragover'].forEach((evt) => {
                    dropzone.addEventListener(evt, (e) => {
                        e.preventDefault();
                        dropzone.classList.add('is-dragover');
                    });
                });
                ['dragleave', 'drop'].forEach((evt) => {
                    dropzone.addEventListener(evt, (e) => {
                        e.preventDefault();
                        dropzone.classList.remove('is-dragover');
                    });
                });
                dropzone.addEventListener('drop', (e) => {
                    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
                        input.files = e.dataTransfer.files;
                        validateSelectedFile(e.dataTransfer.files[0]);
                    }
                });
            }

            const form = input.closest('form');
            if (form) {
                form.addEventListener('submit', (ev) => {
                    const file = input.files && input.files[0];
                    if (input.hasAttribute('required') && !file) {
                        ev.preventDefault();
                        if (errorDisplay) errorDisplay.textContent = 'Please select a document file to upload.';
                        return;
                    }
                    if (file && !validateSelectedFile(file)) {
                        ev.preventDefault();
                    }
                });
            }
        });
    }

    /**
     * Live password strength indicator & policy checklist.
     */
    function initPasswordStrength() {
        document.querySelectorAll('input[type="password"][data-strength-meter]').forEach((input) => {
            const bar = document.getElementById(input.getAttribute('data-strength-meter'));
            const checklist = document.querySelector(`[data-policy-for="${input.id}"]`);

            input.addEventListener('input', () => {
                const v = input.value;
                const rules = {
                    length: v.length >= 12,
                    upper: /[A-Z]/.test(v),
                    lower: /[a-z]/.test(v),
                    number: /[0-9]/.test(v),
                    special: /[^A-Za-z0-9]/.test(v),
                };
                const score = Object.values(rules).filter(Boolean).length;

                if (checklist) {
                    Object.keys(rules).forEach((key) => {
                        const li = checklist.querySelector(`[data-rule="${key}"]`);
                        if (li) li.classList.toggle('is-met', rules[key]);
                    });
                }

                if (bar) {
                    bar.className = 'strength-bar';
                    bar.style.width = `${(score / 5) * 100}%`;
                    if (score <= 2) bar.classList.add('strength-weak');
                    else if (score === 3) bar.classList.add('strength-fair');
                    else if (score === 4) bar.classList.add('strength-good');
                    else bar.classList.add('strength-strong');
                }
            });
        });

        // Password confirmation match hint
        document.querySelectorAll('form[data-password-confirm]').forEach((form) => {
            form.addEventListener('submit', (ev) => {
                const pw = form.querySelector('[data-pw-new]');
                const confirm = form.querySelector('[data-pw-confirm]');
                if (pw && confirm && pw.value !== confirm.value) {
                    ev.preventDefault();
                    confirm.classList.add('is-invalid');
                    showToast('New password and confirmation do not match.');
                }
            });
        });
    }

    /**
     * Progress bar widths from data-bar-width (avoids inline style attributes for strict CSP).
     */
    function initDataBars() {
        document.querySelectorAll('[data-bar-width]').forEach((el) => {
            const pct = Math.min(100, Math.max(0, Number(el.getAttribute('data-bar-width') || 0)));
            el.style.width = `${pct}%`;
        });
    }

    /**
     * Live inactivity session countdown & warning modal with CSRF-protected keepalive fetch.
     */
    function initSessionTimeoutMonitor() {
        const body = document.body;
        if (!body.hasAttribute('data-session-remaining')) return;

        let remaining = Number(body.getAttribute('data-session-remaining') || 900);
        const warningAt = Number(body.getAttribute('data-session-warning') || 120);
        const keepaliveUrl = body.getAttribute('data-keepalive-url') || '';
        const logoutUrl = body.getAttribute('data-logout-url') || 'login.php?reason=timeout';
        const timerDisplay = document.getElementById('sessionTimerDisplay');
        const pill = timerDisplay ? timerDisplay.closest('.session-pill') : null;
        const modal = document.getElementById('sessionTimeoutModal');
        const countdownEl = document.getElementById('timeoutCountdown');
        const keepBtn = document.getElementById('keepSessionAliveBtn');
        const csrfMeta = document.querySelector('meta[name="csrf-token"]');
        const csrfToken = csrfMeta ? csrfMeta.getAttribute('content') : '';

        function render() {
            const txt = formatClock(remaining);
            if (timerDisplay) timerDisplay.textContent = txt;
            if (countdownEl) countdownEl.textContent = txt;

            if (remaining <= warningAt && remaining > 0) {
                if (pill) pill.classList.add('is-warning');
                if (modal) modal.classList.remove('is-hidden');
            } else {
                if (pill) pill.classList.remove('is-warning');
                if (modal) modal.classList.add('is-hidden');
            }

            if (remaining <= 0) {
                window.location.href = logoutUrl;
            }
        }

        render();
        const interval = setInterval(() => {
            remaining -= 1;
            render();
            if (remaining <= 0) clearInterval(interval);
        }, 1000);

        if (keepBtn && keepaliveUrl) {
            keepBtn.addEventListener('click', () => {
                keepBtn.disabled = true;
                fetch(keepaliveUrl, {
                    method: 'POST',
                    credentials: 'same-origin',
                    headers: {
                        'Accept': 'application/json',
                        'X-CSRF-Token': csrfToken,
                    },
                })
                    .then((r) => r.json())
                    .then((data) => {
                        if (data && data.ok) {
                            remaining = Number(data.remaining || 900);
                            render();
                            showToast('Session extended.');
                        } else {
                            window.location.href = logoutUrl;
                        }
                    })
                    .catch(() => {
                        showToast('Could not reach server to extend session.');
                    })
                    .finally(() => {
                        keepBtn.disabled = false;
                    });
            });
        }
    }

    /**
     * Auto-focus edit modal/panel toggle helper in admin user management.
     */
    function initEditTogglePanels() {
        document.querySelectorAll('[data-toggle-target]').forEach((btn) => {
            btn.addEventListener('click', () => {
                const targetId = btn.getAttribute('data-toggle-target');
                const panel = targetId ? document.getElementById(targetId) : null;
                if (panel) panel.classList.toggle('is-hidden');
            });
        });
    }

    /**
     * Auto-select toggle for batch integrity verification checkboxes.
     */
    function initSelectAll() {
        document.querySelectorAll('[data-select-all]').forEach((master) => {
            const selector = master.getAttribute('data-select-all');
            master.addEventListener('change', () => {
                document.querySelectorAll(selector).forEach((cb) => {
                    cb.checked = master.checked;
                });
            });
        });
    }

    /**
     * Accessible Light/Dark Theme Switcher persisted in localStorage.
     */
    function applyTheme(theme) {
        const isDark = theme === 'dark';
        document.documentElement.setAttribute('data-theme', isDark ? 'dark' : 'light');
        const btn = document.getElementById('themeToggleBtn');
        if (btn) {
            btn.setAttribute('aria-pressed', isDark ? 'true' : 'false');
            btn.setAttribute('aria-label', isDark ? 'Switch to light theme' : 'Switch to dark theme');
        }
    }

    function initThemeToggle() {
        let saved = null;
        try {
            saved = window.localStorage.getItem('securedocs_theme');
        } catch (_e) {}
        const preferred = saved || (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
        applyTheme(preferred);

        const btn = document.getElementById('themeToggleBtn');
        if (btn) {
            btn.addEventListener('click', () => {
                const current = document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
                const next = current === 'dark' ? 'light' : 'dark';
                applyTheme(next);
                try {
                    window.localStorage.setItem('securedocs_theme', next);
                } catch (_e) {}
            });
        }
    }

    document.addEventListener('DOMContentLoaded', () => {
        initThemeToggle();
        initMobileSidebar();
        initDismissibleAlerts();
        initConfirmForms();
        initPrintButtons();
        initCopyButtons();
        initFileUploadValidation();
        initPasswordStrength();
        initDataBars();
        initSessionTimeoutMonitor();
        initEditTogglePanels();
        initSelectAll();
    });
})();
