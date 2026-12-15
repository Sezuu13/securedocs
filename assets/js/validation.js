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
     * Mobile sidebar toggle with backdrop & Escape support.
     */
    function initMobileSidebar() {
        const btn = document.getElementById('mobileMenuBtn');
        const sidebar = document.getElementById('sidebar');
        if (!btn || !sidebar) return;

        let backdrop = document.getElementById('sidebarBackdrop');
        if (!backdrop) {
            backdrop = document.createElement('div');
            backdrop.id = 'sidebarBackdrop';
            backdrop.className = 'sidebar-backdrop';
            backdrop.setAttribute('aria-hidden', 'true');
            document.body.appendChild(backdrop);
        }

        function setOpen(open) {
            sidebar.classList.toggle('is-open', open);
            backdrop.classList.toggle('is-visible', open);
            btn.setAttribute('aria-expanded', open ? 'true' : 'false');
        }

        btn.addEventListener('click', () => {
            setOpen(!sidebar.classList.contains('is-open'));
        });

        backdrop.addEventListener('click', () => setOpen(false));

        document.addEventListener('click', (ev) => {
            if (
                sidebar.classList.contains('is-open') &&
                !sidebar.contains(ev.target) &&
                !btn.contains(ev.target)
            ) {
                setOpen(false);
            }
        });

        document.addEventListener('keydown', (ev) => {
            if (ev.key === 'Escape' && sidebar.classList.contains('is-open')) {
                setOpen(false);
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
        const BLOCKED_EMBEDDED_EXTENSIONS = [
            'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'phar',
            'exe', 'dll', 'bat', 'cmd', 'com', 'msi', 'scr', 'pif',
            'sh', 'bash', 'zsh', 'ps1', 'psm1', 'vbs', 'vbe', 'js',
            'jse', 'wsf', 'wsh', 'hta', 'cpl', 'jar', 'jsp', 'asp',
            'aspx', 'cgi', 'pl', 'py', 'rb', 'html', 'htm', 'svg',
        ];

        function formatFileSize(bytes) {
            if (bytes < 1024) return `${bytes} B`;
            if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
            return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
        }

        document.querySelectorAll('input[type="file"][data-validate-upload]').forEach((input) => {
            const dropzone = input.closest('[data-dropzone]');
            const form = input.closest('form');
            const promptEl = dropzone ? dropzone.querySelector('[data-dropzone-prompt]') : null;
            const fileCard = dropzone ? dropzone.querySelector('[data-file-card]') : null;
            const nameDisplay = dropzone ? dropzone.querySelector('[data-file-name]') : null;
            const metaDisplay = dropzone ? dropzone.querySelector('[data-file-meta]') : null;
            const removeBtn = dropzone ? dropzone.querySelector('[data-file-remove]') : null;
            const errorDisplay = (dropzone && dropzone.parentElement
                ? dropzone.parentElement.querySelector('[data-file-error]')
                : null) || (dropzone ? dropzone.querySelector('[data-file-error]') : null);
            const progressEl = form ? form.querySelector('[data-upload-progress]') : null;
            const submitBtn = form ? form.querySelector('[data-submit-btn]') : null;
            const submitLabel = form ? form.querySelector('[data-submit-label]') : null;

            const rawAllowed = (input.getAttribute('data-allowed-extensions') || '').trim();
            const allowedExts = rawAllowed
                ? rawAllowed.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean)
                : DEFAULT_ALLOWED_EXTENSIONS;

            function setFileError(msg) {
                if (errorDisplay) errorDisplay.textContent = msg || '';
                input.classList.toggle('is-invalid', Boolean(msg));
                if (dropzone) dropzone.classList.toggle('is-invalid', Boolean(msg));
            }

            function clearFileSelection(refocusDropzone) {
                input.value = '';
                setFileError('');
                if (nameDisplay) nameDisplay.textContent = '';
                if (metaDisplay) metaDisplay.textContent = '';
                if (fileCard) fileCard.classList.add('is-hidden');
                if (promptEl) promptEl.classList.remove('is-hidden');
                if (refocusDropzone && dropzone) dropzone.focus();
            }

            function showFileCard(file, ext) {
                const typeLabel = file.type ? `${ext.toUpperCase()} · ${file.type}` : `${ext.toUpperCase()} file`;
                if (fileCard && promptEl) {
                    if (nameDisplay) nameDisplay.textContent = file.name;
                    if (metaDisplay) metaDisplay.textContent = `${typeLabel} · ${formatFileSize(file.size)}`;
                    promptEl.classList.add('is-hidden');
                    fileCard.classList.remove('is-hidden');
                } else if (nameDisplay) {
                    nameDisplay.textContent = `Selected: ${file.name} (${formatFileSize(file.size)})`;
                }
            }

            function validateSelectedFile(file) {
                setFileError('');
                if (nameDisplay) nameDisplay.textContent = '';
                if (metaDisplay) metaDisplay.textContent = '';

                if (!file) {
                    if (fileCard) fileCard.classList.add('is-hidden');
                    if (promptEl) promptEl.classList.remove('is-hidden');
                    return true;
                }

                const parts = file.name.toLowerCase().split('.');
                const ext = parts.length > 1 ? parts[parts.length - 1] : '';
                const embeddedBad = parts.length > 2
                    ? parts.slice(0, -1).find((seg) => seg && BLOCKED_EMBEDDED_EXTENSIONS.includes(seg))
                    : null;

                if (embeddedBad) {
                    showFileCard(file, ext || 'file');
                    setFileError(`Filename contains a prohibited embedded extension (.${embeddedBad}). Double-extension files are blocked.`);
                    return false;
                }

                if (!allowedExts.includes(ext)) {
                    showFileCard(file, ext || 'unknown');
                    setFileError(`Unsupported file type (.${ext || 'none'}). Please choose an allowed document, spreadsheet, presentation, text, image, or archive format.`);
                    return false;
                }

                if (file.size === 0) {
                    showFileCard(file, ext);
                    setFileError('Selected file is empty (0 bytes). Please choose a non-empty file.');
                    return false;
                }

                if (file.size > MAX_FILE_BYTES) {
                    showFileCard(file, ext);
                    setFileError(`File is ${formatFileSize(file.size)}, exceeding the 10 MB maximum upload limit.`);
                    return false;
                }

                showFileCard(file, ext);
                return true;
            }

            input.addEventListener('change', () => {
                validateSelectedFile(input.files && input.files[0]);
            });

            if (removeBtn) {
                removeBtn.addEventListener('click', (ev) => {
                    ev.preventDefault();
                    ev.stopPropagation();
                    clearFileSelection(true);
                });
            }

            if (dropzone) {
                dropzone.addEventListener('click', (ev) => {
                    if (ev.target === input) return;
                    if (removeBtn && (ev.target === removeBtn || removeBtn.contains(ev.target))) return;
                    input.click();
                });

                dropzone.addEventListener('keydown', (ev) => {
                    if (ev.key === 'Enter' || ev.key === ' ') {
                        if (removeBtn && (ev.target === removeBtn || removeBtn.contains(ev.target))) return;
                        ev.preventDefault();
                        input.click();
                    }
                });

                let dragDepth = 0;
                dropzone.addEventListener('dragenter', (e) => {
                    e.preventDefault();
                    dragDepth += 1;
                    dropzone.classList.add('is-dragover');
                });
                dropzone.addEventListener('dragover', (e) => {
                    e.preventDefault();
                    dropzone.classList.add('is-dragover');
                });
                dropzone.addEventListener('dragleave', (e) => {
                    e.preventDefault();
                    dragDepth = Math.max(0, dragDepth - 1);
                    if (dragDepth === 0) {
                        dropzone.classList.remove('is-dragover');
                    }
                });
                dropzone.addEventListener('drop', (e) => {
                    e.preventDefault();
                    dragDepth = 0;
                    dropzone.classList.remove('is-dragover');
                    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
                        try {
                            input.files = e.dataTransfer.files;
                        } catch (err) {
                            // Some browsers disallow assigning DataTransfer.files directly
                        }
                        validateSelectedFile(e.dataTransfer.files[0]);
                    }
                });
            }

            if (form) {
                form.addEventListener('submit', (ev) => {
                    const file = input.files && input.files[0];
                    if (input.hasAttribute('required') && !file) {
                        ev.preventDefault();
                        setFileError('Please select a document file to upload.');
                        if (dropzone) dropzone.focus();
                        return;
                    }
                    if (file && !validateSelectedFile(file)) {
                        ev.preventDefault();
                        if (dropzone) dropzone.focus();
                        return;
                    }

                    // Show progress & prevent duplicate submissions when form is valid
                    if (!ev.defaultPrevented) {
                        if (progressEl) progressEl.classList.remove('is-hidden');
                        if (submitBtn) {
                            submitBtn.disabled = true;
                            submitBtn.setAttribute('aria-busy', 'true');
                        }
                        if (submitLabel) {
                            submitLabel.textContent = 'Uploading & Verifying...';
                        }
                    }
                });
            }
        });
    }

    /**
     * Upload form enhancements: live character counters, inline error clearing,
     * and active classification tier highlighting.
     */
    function initUploadFormEnhancements() {
        const uploadForm = document.querySelector('form[data-upload-form]');
        if (!uploadForm) return;

        // Live character counters
        uploadForm.querySelectorAll('[data-char-counter-for]').forEach((counter) => {
            const targetId = counter.getAttribute('data-char-counter-for');
            const field = targetId ? document.getElementById(targetId) : null;
            const max = parseInt(counter.getAttribute('data-max') || '0', 10);
            if (!field || !max) return;

            function updateCounter() {
                const len = field.value.length;
                const formattedLen = max >= 1000 ? len.toLocaleString() : String(len);
                const formattedMax = max >= 1000 ? max.toLocaleString() : String(max);
                counter.textContent = `${formattedLen} / ${formattedMax}`;
                counter.classList.toggle('is-warning', len >= Math.floor(max * 0.9) && len <= max);
                counter.classList.toggle('is-over', len > max);
            }

            field.addEventListener('input', updateCounter);
            updateCounter();
        });

        // Clear inline field error on user input/change
        uploadForm.querySelectorAll('[data-field-error]').forEach((errEl) => {
            const fieldName = errEl.getAttribute('data-field-error');
            const field = fieldName ? uploadForm.querySelector(`[name="${fieldName}"]`) : null;
            if (!field) return;

            const evtName = field.tagName === 'SELECT' ? 'change' : 'input';
            field.addEventListener(evtName, () => {
                if (errEl.textContent) {
                    errEl.textContent = '';
                    field.classList.remove('is-invalid');
                    field.setAttribute('aria-invalid', 'false');
                }
            });
        });

        // Client-side convenience check for Title & Description before submit
        uploadForm.addEventListener('submit', (ev) => {
            const titleEl = uploadForm.querySelector('#title');
            const descEl = uploadForm.querySelector('#description');
            const titleErr = uploadForm.querySelector('[data-field-error="title"]');
            const descErr = uploadForm.querySelector('[data-field-error="description"]');
            let firstInvalid = null;

            if (titleEl) {
                const t = titleEl.value.trim();
                if (t.length < 3 || t.length > 180) {
                    if (titleErr) titleErr.textContent = 'Document title must be between 3 and 180 characters.';
                    titleEl.classList.add('is-invalid');
                    titleEl.setAttribute('aria-invalid', 'true');
                    firstInvalid = firstInvalid || titleEl;
                }
            }

            if (descEl) {
                const d = descEl.value.trim();
                if (d.length === 0 || d.length > 3000) {
                    if (descErr) descErr.textContent = 'Please provide a document description (max 3,000 characters).';
                    descEl.classList.add('is-invalid');
                    descEl.setAttribute('aria-invalid', 'true');
                    firstInvalid = firstInvalid || descEl;
                }
            }

            if (firstInvalid) {
                ev.preventDefault();
                ev.stopImmediatePropagation();
                firstInvalid.focus();
            }
        }, true);

        // Highlight active classification in the 4-Tier Classification Guide
        const classSelect = document.getElementById('classification');
        const guide = document.querySelector('[data-classification-guide]');
        if (classSelect && guide) {
            function syncClassificationGuide() {
                const val = classSelect.value;
                guide.querySelectorAll('[data-classification-tier]').forEach((item) => {
                    item.classList.toggle('is-active', item.getAttribute('data-classification-tier') === val);
                });
            }

            classSelect.addEventListener('change', syncClassificationGuide);
            syncClassificationGuide();
        }

        // Progressive Submission Checklist (1: Details, 2: Classification & Ownership, 3: File)
        const checklist = document.querySelector('[data-submission-checklist]');
        if (checklist) {
            const titleEl = document.getElementById('title');
            const descEl = document.getElementById('description');
            const catEl = document.getElementById('category');
            const deptEl = uploadForm.querySelector('[name="department_id"]');
            const fileEl = document.getElementById('document_file');
            const progressPill = checklist.querySelector('[data-checklist-progress]');
            const progressBar = checklist.querySelector('[data-checklist-bar]');
            const stepEls = {
                details: checklist.querySelector('[data-checklist-step="details"]'),
                classification: checklist.querySelector('[data-checklist-step="classification"]'),
                file: checklist.querySelector('[data-checklist-step="file"]'),
            };
            const itemEls = {
                title: checklist.querySelector('[data-checklist-item="title"]'),
                description: checklist.querySelector('[data-checklist-item="description"]'),
                category: checklist.querySelector('[data-checklist-item="category"]'),
                classification: checklist.querySelector('[data-checklist-item="classification"]'),
                department: checklist.querySelector('[data-checklist-item="department"]'),
                file: checklist.querySelector('[data-checklist-item="file"]'),
            };

            function syncSubmissionChecklist() {
                const titleVal = titleEl ? titleEl.value.trim() : '';
                const descVal = descEl ? descEl.value.trim() : '';
                const titleOk = titleVal.length >= 3 && titleVal.length <= 180;
                const descOk = descVal.length > 0 && descVal.length <= 3000;
                const detailsOk = titleOk && descOk;

                const catOk = !catEl || catEl.value.trim().length > 0;
                const classOk = !classSelect || classSelect.value.trim().length > 0;
                const deptOk = !deptEl || deptEl.value.trim().length > 0;
                const classificationOk = catOk && classOk && deptOk;

                const fileOk = Boolean(
                    fileEl
                    && fileEl.files
                    && fileEl.files.length > 0
                    && !fileEl.classList.contains('is-invalid')
                );

                const itemStatus = {
                    title: titleOk,
                    description: descOk,
                    category: catOk,
                    classification: classOk,
                    department: deptOk,
                    file: fileOk,
                };

                const itemKeys = Object.keys(itemStatus);
                let doneItems = 0;
                itemKeys.forEach((key) => {
                    const done = itemStatus[key];
                    if (done) doneItems += 1;
                    if (itemEls[key]) {
                        itemEls[key].classList.toggle('is-done', done);
                    }
                });

                if (progressBar) {
                    const pct = Math.round((doneItems / itemKeys.length) * 100);
                    progressBar.style.width = `${pct}%`;
                    progressBar.classList.toggle('is-ready', doneItems === itemKeys.length);
                }

                const status = {
                    details: detailsOk,
                    classification: classificationOk,
                    file: fileOk,
                };

                let completed = 0;
                let activeAssigned = false;

                ['details', 'classification', 'file'].forEach((key) => {
                    const el = stepEls[key];
                    if (!el) return;
                    const done = status[key];
                    if (done) completed += 1;

                    el.classList.toggle('is-complete', done);
                    const isActive = !done && !activeAssigned;
                    el.classList.toggle('is-active', isActive);
                    if (isActive) activeAssigned = true;
                });

                if (progressPill) {
                    progressPill.textContent = completed === 3 ? '3 / 3 Ready' : `${completed} / 3`;
                    progressPill.classList.toggle('is-ready', completed === 3);
                }
            }

            uploadForm.addEventListener('input', syncSubmissionChecklist);
            uploadForm.addEventListener('change', syncSubmissionChecklist);
            const removeFileBtn = uploadForm.querySelector('[data-file-remove]');
            if (removeFileBtn) {
                removeFileBtn.addEventListener('click', () => {
                    queueMicrotask(syncSubmissionChecklist);
                });
            }
            syncSubmissionChecklist();
        }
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
        const bars = document.querySelectorAll('[data-bar-width]');
        if (!bars.length) return;
        const reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

        bars.forEach((el) => {
            const pct = Math.min(100, Math.max(0, Number(el.getAttribute('data-bar-width') || 0)));
            if (reduceMotion) {
                el.style.width = `${pct}%`;
                return;
            }
            el.style.width = '0%';
            requestAnimationFrame(() => {
                requestAnimationFrame(() => {
                    el.style.width = `${pct}%`;
                });
            });
        });
    }

    /**
     * Smoothly count up KPI numbers on load.
     */
    function initKpiCountUp() {
        if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
        const els = document.querySelectorAll('.kpi-value, .integrity-kpi-value, .sec-kpi-value, .users-kpi-value, .bento-highlight-val');
        els.forEach((el, idx) => {
            if (el.classList.contains('kpi-value--neutral')) return;
            const raw = (el.textContent || '').trim();
            const match = raw.match(/^(\d[\d,]*)(\s*\/\s*\d[\d,]*|%)?$/);
            if (!match) return;
            const target = parseInt(match[1].replace(/,/g, ''), 10);
            if (!Number.isFinite(target) || target <= 0) return;
            const suffix = match[2] || '';
            const hadCommas = match[1].includes(',');
            const duration = 620;
            const delay = Math.min(idx * 45, 250);

            el.textContent = `0${suffix}`;
            setTimeout(() => {
                const start = performance.now();
                function tick(now) {
                    const t = Math.min(1, (now - start) / duration);
                    const eased = 1 - Math.pow(1 - t, 3);
                    const current = Math.round(target * eased);
                    el.textContent = (hadCommas ? current.toLocaleString() : String(current)) + suffix;
                    if (t < 1) {
                        requestAnimationFrame(tick);
                    } else {
                        el.textContent = raw;
                    }
                }
                requestAnimationFrame(tick);
            }, delay);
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
                btn.textContent = show ? 'Hide' : 'Show';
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
                }).then(async (res) => {
                    if (res.redirected && res.ok) {
                        window.location.reload();
                        return;
                    }
                    const html = await res.text();
                    const doc = new DOMParser().parseFromString(html, 'text/html');
                    const errAlert = doc.querySelector('.alert-error');
                    if (errAlert && errAlert.textContent.trim() !== '') {
                        saveBtn.disabled = false;
                        modal.classList.add('is-hidden');
                        loadedImg = null;
                        setErr(errAlert.textContent.trim());
                        return;
                    }
                    if (!res.ok) {
                        saveBtn.disabled = false;
                        modal.classList.add('is-hidden');
                        loadedImg = null;
                        setErr('Upload failed (HTTP ' + res.status + '). Please try again.');
                        return;
                    }
                    window.location.reload();
                }).catch(() => {
                    saveBtn.disabled = false;
                    setErr('Upload failed. Please try again.');
                });
            }, 'image/jpeg', 0.9);
        });
    }

    /**
     * Keyboard-accessible row "More" action dropdown menus.
     */
    function initActionMenus() {
        const wraps = Array.from(document.querySelectorAll('[data-action-menu-wrap]'));
        if (wraps.length === 0) return;

        function closeAll(exceptWrap) {
            wraps.forEach((wrap) => {
                if (wrap === exceptWrap) return;
                const trigger = wrap.querySelector('[data-action-menu-trigger]');
                const menu = wrap.querySelector('[data-action-menu]');
                if (menu) {
                    menu.classList.add('is-hidden');
                    menu.classList.remove('is-dropup');
                }
                if (trigger) trigger.setAttribute('aria-expanded', 'false');
            });
        }

        function openMenu(wrap, focusTarget) {
            const trigger = wrap.querySelector('[data-action-menu-trigger]');
            const menu = wrap.querySelector('[data-action-menu]');
            if (!trigger || !menu) return;

            closeAll(wrap);
            menu.classList.remove('is-hidden', 'is-dropup');
            trigger.setAttribute('aria-expanded', 'true');

            // Flip upward if dropdown overflows the bottom of viewport or table scroll container
            const rect = menu.getBoundingClientRect();
            const tableWrap = wrap.closest('.users-table-wrap');
            const maxBottom = tableWrap
                ? Math.min(window.innerHeight, tableWrap.getBoundingClientRect().bottom)
                : window.innerHeight;
            if (rect.bottom > maxBottom - 8) {
                menu.classList.add('is-dropup');
            }

            const items = Array.from(menu.querySelectorAll('[role="menuitem"]'));
            if (items.length > 0) {
                if (focusTarget === 'last') {
                    items[items.length - 1].focus();
                } else if (focusTarget === 'first') {
                    items[0].focus();
                }
            }
        }

        function closeMenu(wrap, returnFocus) {
            const trigger = wrap.querySelector('[data-action-menu-trigger]');
            const menu = wrap.querySelector('[data-action-menu]');
            if (menu) {
                menu.classList.add('is-hidden');
                menu.classList.remove('is-dropup');
            }
            if (trigger) {
                trigger.setAttribute('aria-expanded', 'false');
                if (returnFocus) trigger.focus();
            }
        }

        wraps.forEach((wrap) => {
            const trigger = wrap.querySelector('[data-action-menu-trigger]');
            const menu = wrap.querySelector('[data-action-menu]');
            if (!trigger || !menu) return;

            trigger.addEventListener('click', (ev) => {
                ev.stopPropagation();
                const isOpen = !menu.classList.contains('is-hidden');
                if (isOpen) {
                    closeMenu(wrap, false);
                } else {
                    openMenu(wrap, 'first');
                }
            });

            trigger.addEventListener('keydown', (ev) => {
                if (ev.key === 'ArrowDown' || ev.key === 'Enter' || ev.key === ' ') {
                    ev.preventDefault();
                    openMenu(wrap, 'first');
                } else if (ev.key === 'ArrowUp') {
                    ev.preventDefault();
                    openMenu(wrap, 'last');
                } else if (ev.key === 'Escape') {
                    closeMenu(wrap, false);
                }
            });

            menu.addEventListener('keydown', (ev) => {
                const items = Array.from(menu.querySelectorAll('[role="menuitem"]'));
                if (items.length === 0) return;
                const idx = items.indexOf(document.activeElement);

                if (ev.key === 'ArrowDown') {
                    ev.preventDefault();
                    items[(idx + 1) % items.length].focus();
                } else if (ev.key === 'ArrowUp') {
                    ev.preventDefault();
                    items[(idx - 1 + items.length) % items.length].focus();
                } else if (ev.key === 'Home') {
                    ev.preventDefault();
                    items[0].focus();
                } else if (ev.key === 'End') {
                    ev.preventDefault();
                    items[items.length - 1].focus();
                } else if (ev.key === 'Escape') {
                    ev.preventDefault();
                    closeMenu(wrap, true);
                } else if (ev.key === 'Tab') {
                    closeMenu(wrap, false);
                }
            });
        });

        document.addEventListener('click', (ev) => {
            const target = ev.target;
            if (!wraps.some((wrap) => wrap.contains(target))) {
                closeAll(null);
            }
        });
    }

    /**
     * Edit User modal with live User Profile summary and keyboard/backdrop close.
     */
    function initEditUserModal() {
        const modal = document.getElementById('editUserModal');
        if (!modal) return;

        const triggers = Array.from(document.querySelectorAll('[data-edit-user-trigger]'));
        const closeBtns = Array.from(modal.querySelectorAll('[data-close-edit-modal]'));
        const usernameLabel = document.getElementById('editModalUsernameLabel');
        const avatarHost = document.getElementById('editModalAvatar');
        const profileName = document.getElementById('editModalProfileName');
        const profileSub = document.getElementById('editModalProfileSub');
        const profileBadges = document.getElementById('editModalProfileBadges');
        const lastLoginEl = document.getElementById('editModalLastLogin');
        const lastIpEl = document.getElementById('editModalLastIp');
        const pwAgeEl = document.getElementById('editModalPwAge');

        const editUserId = document.getElementById('edit_user_id');
        const resetUserId = document.getElementById('reset_pw_user_id');
        const fullNameInput = document.getElementById('edit_full_name');
        const emailInput = document.getElementById('edit_email');
        const roleSelect = document.getElementById('edit_role');
        const deptSelect = document.getElementById('edit_dept');
        const reasonInput = document.getElementById('dept_change_reason');
        const tempPwInput = document.getElementById('temp_password');

        let lastTrigger = null;

        function makeBadge(className, text) {
            const span = document.createElement('span');
            span.className = 'badge ' + className;
            span.textContent = text;
            return span;
        }

        function populateFromTrigger(btn) {
            const d = btn.dataset;
            if (usernameLabel) usernameLabel.textContent = d.userUsername || '';
            if (profileName) profileName.textContent = d.userFullname || '';
            if (profileSub) {
                profileSub.textContent = `${d.userUsername || ''} · ${d.userEmpcode || ''} · ${d.userEmail || ''}`;
            }

            if (avatarHost) {
                avatarHost.innerHTML = '';
                const wrap = document.createElement('span');
                if (d.userAvatarUrl) {
                    wrap.className = 'avatar-circle avatar-md';
                    const img = document.createElement('img');
                    img.src = d.userAvatarUrl;
                    img.alt = d.userFullname || 'User';
                    img.className = 'avatar-img';
                    wrap.appendChild(img);
                } else {
                    const palette = d.userPalette || '0';
                    wrap.className = `avatar-circle avatar-md avatar-tone-${palette}`;
                    wrap.setAttribute('aria-hidden', 'true');
                    wrap.textContent = d.userInitials || 'SD';
                }
                avatarHost.appendChild(wrap);
            }

            if (profileBadges) {
                profileBadges.innerHTML = '';
                const st = d.userStatus || 'Active';
                const statusClass = st === 'Active'
                    ? 'badge--status badge-public'
                    : (st === 'Locked' ? 'badge--status badge-compromised' : 'badge--status badge-neutral');
                profileBadges.appendChild(makeBadge(statusClass, st));
                profileBadges.appendChild(makeBadge('badge--role badge-role', d.userRole || ''));
                profileBadges.appendChild(makeBadge('badge--dept badge-dept--soft', d.userDeptCode || ''));
                const mfaOn = d.userMfa === '1';
                profileBadges.appendChild(makeBadge(
                    mfaOn ? 'badge--status badge-public' : 'badge--status badge-mfa-off',
                    mfaOn ? 'Enabled' : 'Off'
                ));
            }

            if (lastLoginEl) lastLoginEl.textContent = d.userLastLogin || 'Never';
            if (lastIpEl) lastIpEl.textContent = `IP: ${d.userLastIp || '—'}`;
            if (pwAgeEl) pwAgeEl.textContent = d.userPwAge || 'Never';

            if (editUserId) editUserId.value = d.userId || '';
            if (resetUserId) resetUserId.value = d.userId || '';
            if (fullNameInput) fullNameInput.value = d.userFullname || '';
            if (emailInput) emailInput.value = d.userEmail || '';
            if (roleSelect) roleSelect.value = d.userRole || '';
            if (deptSelect) deptSelect.value = d.userDeptId || '';
            if (reasonInput) reasonInput.value = '';
            if (tempPwInput) tempPwInput.value = '';
        }

        function openModal(btn) {
            lastTrigger = btn;
            populateFromTrigger(btn);
            modal.classList.remove('is-hidden');
            if (fullNameInput) fullNameInput.focus();
        }

        function closeModal() {
            modal.classList.add('is-hidden');
            if (window.location.search.includes('edit=')) {
                const url = new URL(window.location.href);
                url.searchParams.delete('edit');
                window.history.replaceState({}, '', url.pathname + (url.search ? url.search : ''));
            }
            if (lastTrigger && typeof lastTrigger.focus === 'function') {
                lastTrigger.focus();
            }
        }

        triggers.forEach((btn) => {
            btn.addEventListener('click', (ev) => {
                ev.preventDefault();
                openModal(btn);
            });
        });

        closeBtns.forEach((btn) => {
            btn.addEventListener('click', closeModal);
        });

        modal.addEventListener('click', (ev) => {
            if (ev.target === modal) closeModal();
        });

        document.addEventListener('keydown', (ev) => {
            if (ev.key === 'Escape' && !modal.classList.contains('is-hidden')) {
                closeModal();
            }
        });
    }

    /**
     * Create New Account modal with focus management and keyboard/backdrop close.
     */
    function initCreateUserModal() {
        const modal = document.getElementById('createUserModal');
        if (!modal) return;

        const triggers = Array.from(document.querySelectorAll('[data-open-create-modal]'));
        const closeBtns = Array.from(modal.querySelectorAll('[data-close-create-modal]'));
        const firstInput = document.getElementById('new_full_name');
        const avatarInput = document.getElementById('new_avatar_file');
        const avatarImg = document.getElementById('newAvatarPreviewImg');
        const avatarInitials = document.getElementById('newAvatarInitials');
        let lastTrigger = null;

        if (avatarInput && avatarImg && avatarInitials) {
            avatarInput.addEventListener('change', () => {
                const file = avatarInput.files && avatarInput.files[0];
                if (!file) {
                    avatarImg.src = '';
                    avatarImg.classList.add('is-hidden');
                    avatarInitials.classList.remove('is-hidden');
                    return;
                }
                const reader = new FileReader();
                reader.onload = (e) => {
                    avatarImg.src = String(e.target?.result || '');
                    avatarImg.classList.remove('is-hidden');
                    avatarInitials.classList.add('is-hidden');
                };
                reader.readAsDataURL(file);
            });
        }

        function openModal(btn) {
            lastTrigger = btn;
            modal.classList.remove('is-hidden');
            if (firstInput) firstInput.focus();
        }

        function closeModal() {
            modal.classList.add('is-hidden');
            if (lastTrigger && typeof lastTrigger.focus === 'function') {
                lastTrigger.focus();
            }
        }

        triggers.forEach((btn) => {
            btn.addEventListener('click', (ev) => {
                ev.preventDefault();
                openModal(btn);
            });
        });

        closeBtns.forEach((btn) => {
            btn.addEventListener('click', closeModal);
        });

        modal.addEventListener('click', (ev) => {
            if (ev.target === modal) closeModal();
        });

        document.addEventListener('keydown', (ev) => {
            if (ev.key === 'Escape' && !modal.classList.contains('is-hidden')) {
                closeModal();
            }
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
        initUploadFormEnhancements();
        initPasswordStrength();
        initPasswordHelpers();
        initDataBars();
        initKpiCountUp();
        initSessionTimeoutMonitor();
        initEditTogglePanels();
        initSelectAll();
        initDebouncedFilters();
        initSavedFilters();
        initBatchIntegrityProgress();
        initUserManagementHelpers();
        initAvatarUploader();
        initActionMenus();
        initEditUserModal();
        initCreateUserModal();
    });
})();
