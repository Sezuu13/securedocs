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
     * Auto-select toggle with indeterminate state, row highlight & dynamic button labels.
     */
    function initSelectAll() {
        document.querySelectorAll('[data-select-all]').forEach((master) => {
            const selector = master.getAttribute('data-select-all');
            if (!selector) return;

            function syncState() {
                const boxes = Array.from(document.querySelectorAll(selector));
                const checkedCount = boxes.filter((cb) => cb.checked).length;
                master.checked = boxes.length > 0 && checkedCount === boxes.length;
                master.indeterminate = checkedCount > 0 && checkedCount < boxes.length;

                boxes.forEach((cb) => {
                    const row = cb.closest('tr');
                    if (row) {
                        row.classList.toggle('row-selected', cb.checked);
                    }
                });

                document.querySelectorAll('[data-selection-label]').forEach((el) => {
                    const emptyTxt = el.getAttribute('data-empty-label') || 'Verify all visible';
                    const selTxt = (el.getAttribute('data-selected-label') || 'Verify {n} selected').replace('{n}', String(checkedCount));
                    el.textContent = checkedCount > 0 ? selTxt : emptyTxt;
                });

                document.querySelectorAll('[data-bulk-bar]').forEach((bar) => {
                    bar.classList.toggle('is-hidden', checkedCount === 0);
                });
            }

            master.addEventListener('change', () => {
                document.querySelectorAll(selector).forEach((cb) => {
                    cb.checked = master.checked;
                });
                syncState();
            });

            document.querySelectorAll(selector).forEach((cb) => {
                cb.addEventListener('change', syncState);
            });

            syncState();
        });
    }

    /**
     * Header user avatar dropdown menu.
     */
    function initUserMenu() {
        const trigger = document.getElementById('userMenuTrigger');
        const dropdown = document.getElementById('userMenuDropdown');
        if (!trigger || !dropdown) return;

        function closeMenu() {
            dropdown.classList.add('is-hidden');
            trigger.setAttribute('aria-expanded', 'false');
        }

        trigger.addEventListener('click', (ev) => {
            ev.stopPropagation();
            const isOpen = !dropdown.classList.contains('is-hidden');
            dropdown.classList.toggle('is-hidden', isOpen);
            trigger.setAttribute('aria-expanded', isOpen ? 'false' : 'true');
        });

        document.addEventListener('click', (ev) => {
            if (!dropdown.contains(ev.target) && !trigger.contains(ev.target)) {
                closeMenu();
            }
        });

        document.addEventListener('keydown', (ev) => {
            if (ev.key === 'Escape') {
                closeMenu();
            }
        });
    }

    /**
     * Password visibility toggle and confirm-match indicator.
     */
    function initPasswordHelpers() {
        document.querySelectorAll('[data-toggle-pw]').forEach((btn) => {
            btn.addEventListener('click', () => {
                const targetId = btn.getAttribute('data-toggle-pw');
                const input = targetId ? document.getElementById(targetId) : null;
                if (!input) return;
                const show = input.type === 'password';
                input.type = show ? 'text' : 'password';
                btn.setAttribute('aria-pressed', show ? 'true' : 'false');
                if (btn.hasAttribute('data-toggle-icon')) {
                    btn.classList.toggle('is-visible', show);
                    btn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
                } else {
                    btn.textContent = show ? 'Hide' : 'Show';
                }
            });
        });

        const newPw = document.querySelector('[data-pw-new]');
        const confirmPw = document.querySelector('[data-pw-confirm]');
        const matchNote = document.getElementById('pwMatchIndicator');
        if (newPw && confirmPw && matchNote) {
            const updateMatch = () => {
                if (!confirmPw.value) {
                    matchNote.textContent = '';
                    return;
                }
                if (newPw.value === confirmPw.value) {
                    matchNote.textContent = 'Passwords match.';
                    matchNote.className = 'text-xs text-success';
                } else {
                    matchNote.textContent = 'Passwords do not match yet.';
                    matchNote.className = 'text-xs text-danger';
                }
            };
            newPw.addEventListener('input', updateMatch);
            confirmPw.addEventListener('input', updateMatch);
        }
    }

    /**
     * Debounced server-side search and auto-applying filter selects.
     */
    function initDebouncedFilters() {
        document.querySelectorAll('[data-auto-submit]').forEach((el) => {
            el.addEventListener('change', () => {
                const form = el.closest('form');
                if (form) form.submit();
            });
        });

        document.querySelectorAll('[data-debounced-search]').forEach((input) => {
            let timer = null;
            input.addEventListener('input', () => {
                clearTimeout(timer);
                timer = setTimeout(() => {
                    const form = input.closest('form');
                    if (form) form.submit();
                }, 380);
            });
        });

        document.querySelectorAll('[data-confirm-link]').forEach((link) => {
            link.addEventListener('click', (ev) => {
                const msg = link.getAttribute('data-confirm-link') || 'Continue?';
                if (!window.confirm(msg)) {
                    ev.preventDefault();
                }
            });
        });
    }

    /**
     * Saved filters in localStorage for Document Vault.
     */
    function initSavedFilters() {
        const saveBtn = document.getElementById('saveVaultFilterBtn');
        const bar = document.getElementById('savedFiltersBar');
        if (!saveBtn || !bar) return;

        const storageKey = saveBtn.getAttribute('data-save-filter-key') || 'securedocs_vault_saved_filters';
        function loadList() {
            try {
                const raw = window.localStorage.getItem(storageKey);
                const parsed = raw ? JSON.parse(raw) : [];
                return Array.isArray(parsed) ? parsed : [];
            } catch (_e) {
                return [];
            }
        }
        function saveList(list) {
            try {
                window.localStorage.setItem(storageKey, JSON.stringify(list));
            } catch (_e) { }
        }
        function render() {
            const list = loadList();
            bar.innerHTML = '';
            if (list.length === 0) {
                bar.classList.add('is-hidden');
                return;
            }
            bar.classList.remove('is-hidden');
            const lbl = document.createElement('span');
            lbl.className = 'text-xs text-muted';
            lbl.textContent = 'Saved filters:';
            bar.appendChild(lbl);

            list.forEach((item, idx) => {
                const chip = document.createElement('span');
                chip.className = 'filter-chip';
                const a = document.createElement('a');
                a.href = item.url;
                a.textContent = item.name;
                const rm = document.createElement('button');
                rm.type = 'button';
                rm.className = 'filter-chip-remove';
                rm.setAttribute('aria-label', 'Delete saved filter ' + item.name);
                rm.textContent = '×';
                rm.addEventListener('click', () => {
                    const next = loadList().filter((_x, i) => i !== idx);
                    saveList(next);
                    render();
                });
                chip.appendChild(a);
                chip.appendChild(rm);
                bar.appendChild(chip);
            });
        }

        saveBtn.addEventListener('click', () => {
            const name = window.prompt('Name this filter preset:');
            if (!name || !name.trim()) return;
            const list = loadList();
            list.push({ name: name.trim().slice(0, 40), url: window.location.pathname + window.location.search });
            saveList(list.slice(-6));
            render();
            showToast('Filter preset saved.');
        });

        render();
    }

    /**
     * Progressive Integrity Verification with X of N progress and Cancel support.
     */
    function initBatchIntegrityProgress() {
        const form = document.getElementById('batchVerifyForm');
        const btn = document.getElementById('verifyActionBtn');
        const wrap = document.getElementById('verifyProgressWrap');
        const text = document.getElementById('verifyProgressText');
        const cancelBtn = document.getElementById('verifyCancelBtn');
        if (!form || !btn || !wrap || !text || !cancelBtn) return;

        let controller = null;
        cancelBtn.addEventListener('click', () => {
            if (controller) controller.abort();
        });

        form.addEventListener('submit', async (ev) => {
            const allBoxes = Array.from(form.querySelectorAll('.verify-cb'));
            const checked = allBoxes.filter((cb) => cb.checked);
            const targets = checked.length > 0 ? checked : allBoxes;
            if (targets.length === 0) return;

            if (checked.length === 0) {
                if (!window.confirm(`Verify all ${targets.length} visible documents?`)) {
                    ev.preventDefault();
                    return;
                }
            }

            if (!window.fetch || !window.AbortController) return;
            ev.preventDefault();

            const csrfMeta = document.querySelector('meta[name="csrf-token"]');
            const csrfToken = csrfMeta ? csrfMeta.getAttribute('content') || '' : '';
            const verifyUrl = btn.getAttribute('data-verify-url') || form.action;

            controller = new AbortController();
            btn.disabled = true;
            wrap.classList.remove('is-hidden');

            let intact = 0;
            let compromised = 0;
            let cancelled = false;

            for (let i = 0; i < targets.length; i++) {
                if (controller.signal.aborted) {
                    cancelled = true;
                    break;
                }
                text.textContent = `${i + 1} of ${targets.length}`;
                const body = new URLSearchParams({
                    csrf_token: csrfToken,
                    mode: 'single',
                    document_id: targets[i].value,
                    ajax: '1',
                });
                try {
                    const res = await fetch(verifyUrl, {
                        method: 'POST',
                        credentials: 'same-origin',
                        signal: controller.signal,
                        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                        body: body.toString(),
                    });
                    const data = await res.json();
                    if (data && data.ok) {
                        if (data.intact) intact++;
                        else compromised++;
                    }
                } catch (err) {
                    if (err && err.name === 'AbortError') {
                        cancelled = true;
                        break;
                    }
                }
            }

            btn.disabled = false;
            wrap.classList.add('is-hidden');
            showToast(cancelled
                ? `Verification cancelled (${intact + compromised} checked).`
                : `Verification complete: ${intact} intact, ${compromised} compromised.`);
            setTimeout(() => window.location.reload(), 900);
        });
    }

    /**
     * Accessible Light/Dark Theme Switcher persisted in localStorage and server-side.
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

    function persistThemeServerSide(theme) {
        const themeUrl = document.body ? document.body.getAttribute('data-theme-url') : '';
        const csrfMeta = document.querySelector('meta[name="csrf-token"]');
        if (!themeUrl || !csrfMeta) return;
        fetch(themeUrl, {
            method: 'POST',
            credentials: 'same-origin',
            headers: {
                'Content-Type': 'application/json',
                'X-CSRF-Token': csrfMeta.getAttribute('content') || '',
            },
            body: JSON.stringify({ theme }),
        }).catch(() => { });
    }

    function initThemeToggle() {
        let saved = null;
        try {
            saved = window.localStorage.getItem('securedocs_theme');
        } catch (_e) { }
        const serverAttr = document.documentElement.getAttribute('data-theme');
        const preferred = saved || ((serverAttr === 'dark' || serverAttr === 'light') ? serverAttr : null)
            || (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
        applyTheme(preferred);

        const btn = document.getElementById('themeToggleBtn');
        if (btn) {
            btn.addEventListener('click', () => {
                const current = document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
                const next = current === 'dark' ? 'light' : 'dark';
                applyTheme(next);
                try {
                    window.localStorage.setItem('securedocs_theme', next);
                } catch (_e) { }
                persistThemeServerSide(next);
            });
        }
    }

    /**
     * User management helpers: deactivation reason prompt, live lockout countdown, live uniqueness check.
     */
    function initUserManagementHelpers() {
        document.querySelectorAll('form[data-prompt-reason]').forEach((form) => {
            form.addEventListener('submit', (ev) => {
                const promptText = form.getAttribute('data-prompt-reason') || 'Enter reason:';
                const reason = window.prompt(promptText);
                if (!reason || !reason.trim()) {
                    ev.preventDefault();
                    return;
                }
                const input = form.querySelector('input[name="reason"]');
                if (input) input.value = reason.trim();
            });
        });

        const lockEls = Array.from(document.querySelectorAll('[data-lock-until]'));
        if (lockEls.length > 0) {
            const updateLocks = () => {
                const nowSec = Math.floor(Date.now() / 1000);
                lockEls.forEach((el) => {
                    const until = parseInt(el.getAttribute('data-lock-until') || '0', 10);
                    const rem = until - nowSec;
                    if (rem <= 0) {
                        el.textContent = 'Lockout expired';
                    } else {
                        const mins = Math.floor(rem / 60);
                        const secs = rem % 60;
                        el.textContent = `${mins}m ${String(secs).padStart(2, '0')}s remaining`;
                    }
                });
            };
            updateLocks();
            setInterval(updateLocks, 1000);
        }

        document.querySelectorAll('input[data-unique-check]').forEach((input) => {
            const msgId = input.id === 'new_username' ? 'usernameUniqueMsg' : 'emailUniqueMsg';
            const msgEl = document.getElementById(msgId);
            if (!msgEl) return;
            let timer = null;
            input.addEventListener('input', () => {
                clearTimeout(timer);
                const val = input.value.trim();
                if (val.length < 3) {
                    msgEl.textContent = '';
                    return;
                }
                timer = setTimeout(() => {
                    const url = input.getAttribute('data-unique-check') + '&value=' + encodeURIComponent(val);
                    fetch(url, { credentials: 'same-origin' })
                        .then((r) => r.json())
                        .then((d) => {
                            if (d && d.available) {
                                msgEl.textContent = 'Available';
                                msgEl.className = 'form-hint text-success';
                            } else {
                                msgEl.textContent = 'Already in use';
                                msgEl.className = 'form-hint text-danger';
                            }
                        })
                        .catch(() => { });
                }, 320);
            });
        });
    }

    /**
     * Profile avatar drag-and-drop, client-side validation, square cropper with zoom & upload.
     */
    function initAvatarUploader() {
        const input = document.getElementById('avatarFileInput');
        const dropzone = document.getElementById('avatarDropzone');
        const errEl = document.getElementById('avatarClientError');
        const modal = document.getElementById('avatarCropModal');
        const canvas = document.getElementById('avatarCropCanvas');
        const zoomRange = document.getElementById('avatarZoomRange');
        const cancelBtn = document.getElementById('avatarCropCancel');
        const saveBtn = document.getElementById('avatarCropSave');
        if (!input || !dropzone || !modal || !canvas || !zoomRange || !cancelBtn || !saveBtn) return;

        const ctx = canvas.getContext('2d');
        const uploadUrl = input.getAttribute('data-avatar-upload-url') || window.location.href;
        let loadedImg = null;
        let zoom = 1;
        let panX = 0;
        let panY = 0;
        let dragging = false;
        let lastX = 0;
        let lastY = 0;

        function setErr(msg) {
            if (errEl) errEl.textContent = msg;
        }

        function drawCrop() {
            if (!loadedImg || !ctx) return;
            const size = canvas.width;
            ctx.clearRect(0, 0, size, size);
            const baseScale = Math.max(size / loadedImg.width, size / loadedImg.height);
            const scale = baseScale * zoom;
            const dw = loadedImg.width * scale;
            const dh = loadedImg.height * scale;
            const dx = (size - dw) / 2 + panX;
            const dy = (size - dh) / 2 + panY;
            ctx.drawImage(loadedImg, dx, dy, dw, dh);
        }

        function handleFile(file) {
            setErr('');
            if (!file) return;
            const allowed = ['image/jpeg', 'image/png', 'image/webp'];
            if (!allowed.includes(file.type)) {
                setErr('Invalid file type. Please choose a JPEG, PNG, or WebP image.');
                return;
            }
            if (file.size > 2 * 1024 * 1024) {
                setErr('Image exceeds the 2 MB maximum size.');
                return;
            }
            const reader = new FileReader();
            reader.onload = (ev) => {
                const img = new Image();
                img.onload = () => {
                    loadedImg = img;
                    zoom = 1;
                    panX = 0;
                    panY = 0;
                    zoomRange.value = '1';
                    modal.classList.remove('is-hidden');
                    drawCrop();
                };
                img.onerror = () => setErr('Could not decode image.');
                img.src = String(ev.target.result || '');
            };
            reader.readAsDataURL(file);
        }

        input.addEventListener('change', () => {
            if (input.files && input.files[0]) handleFile(input.files[0]);
            input.value = '';
        });

        dropzone.addEventListener('dragover', (ev) => {
            ev.preventDefault();
            dropzone.classList.add('is-dragover');
        });
        dropzone.addEventListener('dragleave', () => dropzone.classList.remove('is-dragover'));
        dropzone.addEventListener('drop', (ev) => {
            ev.preventDefault();
            dropzone.classList.remove('is-dragover');
            if (ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0]) {
                handleFile(ev.dataTransfer.files[0]);
            }
        });

        zoomRange.addEventListener('input', () => {
            zoom = parseFloat(zoomRange.value) || 1;
            drawCrop();
        });

        canvas.addEventListener('mousedown', (ev) => {
            dragging = true;
            lastX = ev.clientX;
            lastY = ev.clientY;
        });
        window.addEventListener('mousemove', (ev) => {
            if (!dragging) return;
            panX += ev.clientX - lastX;
            panY += ev.clientY - lastY;
            lastX = ev.clientX;
            lastY = ev.clientY;
            drawCrop();
        });
        window.addEventListener('mouseup', () => { dragging = false; });

        cancelBtn.addEventListener('click', () => {
            modal.classList.add('is-hidden');
            loadedImg = null;
        });

        saveBtn.addEventListener('click', () => {
            if (!loadedImg) return;
            const out = document.createElement('canvas');
            out.width = 512;
            out.height = 512;
            const octx = out.getContext('2d');
            if (!octx) return;

            const scaleFactor = 512 / canvas.width;
            const baseScale = Math.max(canvas.width / loadedImg.width, canvas.height / loadedImg.height) * zoom * scaleFactor;
            const dw = loadedImg.width * baseScale;
            const dh = loadedImg.height * baseScale;
            const dx = (512 - dw) / 2 + panX * scaleFactor;
            const dy = (512 - dh) / 2 + panY * scaleFactor;
            octx.fillStyle = '#ffffff';
            octx.fillRect(0, 0, 512, 512);
            octx.drawImage(loadedImg, dx, dy, dw, dh);

            saveBtn.disabled = true;
            out.toBlob((blob) => {
                if (!blob) {
                    saveBtn.disabled = false;
                    setErr('Failed to encode cropped image.');
                    return;
                }
                const csrfMeta = document.querySelector('meta[name="csrf-token"]');
                const fd = new FormData();
                fd.append('csrf_token', csrfMeta ? csrfMeta.getAttribute('content') || '' : '');
                fd.append('action', 'upload_avatar');
                fd.append('avatar_file', blob, 'avatar.jpg');

                fetch(uploadUrl, {
                    method: 'POST',
                    credentials: 'same-origin',
                    body: fd,
                }).then(() => {
                    window.location.reload();
                }).catch(() => {
                    saveBtn.disabled = false;
                    setErr('Upload failed. Please try again.');
                });
            }, 'image/jpeg', 0.9);
        });
    }

    document.addEventListener('DOMContentLoaded', () => {
        initThemeToggle();
        initUserMenu();
        initMobileSidebar();
        initDismissibleAlerts();
        initConfirmForms();
        initPrintButtons();
        initCopyButtons();
        initFileUploadValidation();
        initPasswordStrength();
        initPasswordHelpers();
        initDataBars();
        initSessionTimeoutMonitor();
        initEditTogglePanels();
        initSelectAll();
        initDebouncedFilters();
        initSavedFilters();
        initBatchIntegrityProgress();
        initUserManagementHelpers();
        initAvatarUploader();
    });
})();
