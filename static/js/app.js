/* ==========================================================================
   Nocel — Shared Client Utilities (Theme, Toasts, Clipboard, Countdowns, SW)
   ========================================================================== */

window.Nocel = (function () {
    'use strict';

    function getCsrfToken() {
        const meta = document.querySelector('meta[name="csrf-token"]');
        return meta ? meta.getAttribute('content') : '';
    }

    function showToast(message, type = 'info') {
        const container = document.getElementById('toastContainer');
        if (!container || !window.bootstrap) return;

        const icons = {
            success: 'bi-check-circle-fill text-success',
            danger: 'bi-exclamation-triangle-fill text-danger',
            warning: 'bi-exclamation-circle-fill text-warning',
            info: 'bi-info-circle-fill text-primary',
        };
        const iconClass = icons[type] || icons.info;

        const toastEl = document.createElement('div');
        toastEl.className = 'toast nocel-toast align-items-center';
        toastEl.setAttribute('role', 'status');
        toastEl.setAttribute('aria-live', 'polite');

        const bodyWrap = document.createElement('div');
        bodyWrap.className = 'd-flex align-items-center';

        const body = document.createElement('div');
        body.className = 'toast-body d-flex align-items-center gap-2 small fw-medium';

        const icon = document.createElement('i');
        icon.className = 'bi ' + iconClass + ' fs-6';
        const span = document.createElement('span');
        span.textContent = message;

        body.appendChild(icon);
        body.appendChild(span);

        const closeBtn = document.createElement('button');
        closeBtn.type = 'button';
        closeBtn.className = 'btn-close me-2 m-auto';
        closeBtn.setAttribute('data-bs-dismiss', 'toast');
        closeBtn.setAttribute('aria-label', 'Tutup');

        bodyWrap.appendChild(body);
        bodyWrap.appendChild(closeBtn);
        toastEl.appendChild(bodyWrap);
        container.appendChild(toastEl);

        const toast = new bootstrap.Toast(toastEl, { delay: 3200 });
        toastEl.addEventListener('hidden.bs.toast', () => toastEl.remove());
        toast.show();
    }

    /**
     * Copy text to clipboard with automatic fallback for non-HTTPS LAN IPs.
     */
    async function copyText(text) {
        if (!text) return false;
        if (navigator.clipboard && window.isSecureContext) {
            try {
                await navigator.clipboard.writeText(text);
                return true;
            } catch (_) {
                // Fall through to legacy textarea copy
            }
        }
        try {
            const ta = document.createElement('textarea');
            ta.value = text;
            ta.setAttribute('readonly', '');
            ta.style.position = 'fixed';
            ta.style.top = '-9999px';
            ta.style.left = '-9999px';
            document.body.appendChild(ta);
            ta.focus();
            ta.select();
            const ok = document.execCommand('copy');
            document.body.removeChild(ta);
            return ok;
        } catch (_) {
            return false;
        }
    }

    function formatBytes(bytes) {
        if (!bytes || bytes <= 0) return '0 B';
        const k = 1024;
        const sizes = ['B', 'KB', 'MB', 'GB'];
        const i = Math.min(Math.floor(Math.log(bytes) / Math.log(k)), sizes.length - 1);
        const val = bytes / Math.pow(k, i);
        return (i === 0 ? Math.round(val) : parseFloat(val.toFixed(1))) + ' ' + sizes[i];
    }

    function formatRemainingSeconds(totalSec) {
        if (totalSec <= 0) return 'Hampir habis';
        const days = Math.floor(totalSec / 86400);
        const hours = Math.floor((totalSec % 86400) / 3600);
        const minutes = Math.floor((totalSec % 3600) / 60);
        if (days > 0) return `${days}h ${hours}j`;
        if (hours > 0) return `${hours}j ${minutes}m`;
        if (minutes > 0) return `${minutes}m`;
        return '< 1m';
    }

    function updateThemeUI(theme) {
        const btn = document.getElementById('themeToggleBtn');
        const metaTheme = document.querySelector('meta[name="theme-color"]');
        if (metaTheme) {
            metaTheme.setAttribute('content', theme === 'dark' ? '#0b1120' : '#ffffff');
        }
        if (btn) {
            const icon = btn.querySelector('i');
            if (icon) {
                icon.className = theme === 'dark' ? 'bi bi-sun-fill text-warning' : 'bi bi-moon-stars-fill';
            }
            btn.setAttribute('aria-label', theme === 'dark' ? 'Ganti ke mode terang' : 'Ganti ke mode gelap');
            btn.setAttribute('title', theme === 'dark' ? 'Mode Terang' : 'Mode Gelap');
        }
    }

    function initThemeToggle() {
        const current = document.documentElement.getAttribute('data-theme') || 'light';
        updateThemeUI(current);

        const btn = document.getElementById('themeToggleBtn');
        if (!btn) return;
        btn.addEventListener('click', () => {
            const cur = document.documentElement.getAttribute('data-theme') || 'light';
            const next = cur === 'dark' ? 'light' : 'dark';
            document.documentElement.setAttribute('data-theme', next);
            try {
                localStorage.setItem('nocel-theme', next);
            } catch (_) {}
            updateThemeUI(next);
        });
    }

    function initCountdowns() {
        const els = document.querySelectorAll('[data-expires-iso]');
        if (!els.length) return;

        function tick() {
            const now = Date.now();
            els.forEach((el) => {
                const iso = el.getAttribute('data-expires-iso');
                if (!iso) return;
                const expMs = Date.parse(iso);
                if (Number.isNaN(expMs)) return;
                const sec = Math.floor((expMs - now) / 1000);
                el.textContent = formatRemainingSeconds(sec);
                const chip = el.closest('.meta-chip');
                if (chip) {
                    chip.classList.toggle('urgent', sec < 1800);
                }
            });
        }

        tick();
        setInterval(tick, 30000);
    }

    function initGenericCopyButtons() {
        document.querySelectorAll('[data-copy-target]').forEach((btn) => {
            btn.addEventListener('click', async () => {
                const selector = btn.getAttribute('data-copy-target');
                const target = document.querySelector(selector);
                if (!target) return;
                const value = target.value !== undefined ? target.value : target.textContent.trim();
                const ok = await copyText(value);
                if (ok) {
                    const msg = btn.getAttribute('data-copy-msg') || 'Berhasil disalin!';
                    showToast(msg, 'success');
                    const icon = btn.querySelector('i');
                    if (icon) {
                        const prev = icon.className;
                        icon.className = 'bi bi-check-lg';
                        setTimeout(() => {
                            icon.className = prev;
                        }, 1600);
                    }
                } else {
                    showToast('Gagal menyalin ke clipboard.', 'danger');
                }
            });
        });

        document.querySelectorAll('[data-share-url]').forEach((btn) => {
            if (!navigator.share) {
                btn.classList.add('d-none');
                return;
            }
            btn.addEventListener('click', async () => {
                try {
                    await navigator.share({
                        title: btn.getAttribute('data-share-title') || 'Nocel Session',
                        url: btn.getAttribute('data-share-url'),
                    });
                } catch (_) {}
            });
        });
    }

    function initPrivateModal() {
        const modalEl = document.getElementById('privateAccessModal');
        if (!modalEl) return;

        if (modalEl.getAttribute('data-auto-open') === '1' && window.bootstrap) {
            const modal = bootstrap.Modal.getOrCreateInstance(modalEl);
            modal.show();
        }

        modalEl.addEventListener('shown.bs.modal', () => {
            const input = modalEl.querySelector('input[name="private_code"]');
            if (input) input.focus();
        });

        const form = modalEl.querySelector('form[data-ajax-private="1"]');
        if (!form) return;
        const errBox = modalEl.querySelector('#privateAccessError');
        const submitBtn = form.querySelector('button[type="submit"]');

        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            if (errBox) {
                errBox.classList.add('d-none');
                errBox.textContent = '';
            }
            if (submitBtn) submitBtn.disabled = true;

            try {
                const resp = await fetch(form.action, {
                    method: 'POST',
                    body: new FormData(form),
                    headers: {
                        'X-Requested-With': 'XMLHttpRequest',
                        'X-CSRFToken': getCsrfToken(),
                    },
                });
                const data = await resp.json().catch(() => ({}));
                if (resp.ok && data.redirect) {
                    window.location.href = data.redirect;
                    return;
                }
                if (errBox) {
                    errBox.textContent = data.error || 'Kode privat salah atau sesi tidak ditemukan.';
                    errBox.classList.remove('d-none');
                }
            } catch (_) {
                if (errBox) {
                    errBox.textContent = 'Koneksi gagal. Periksa jaringan Anda.';
                    errBox.classList.remove('d-none');
                }
            } finally {
                if (submitBtn) submitBtn.disabled = false;
            }
        });
    }

    function initNewSessionSlugPreview() {
        const input = document.getElementById('sessionName');
        const preview = document.getElementById('slugPreview');
        if (!input || !preview) return;

        function update() {
            const raw = input.value.trim();
            const slug = raw
                .replace(/[^a-zA-Z0-9._-]+/g, '_')
                .replace(/^[._-]+|[._-]+$/g, '')
                .slice(0, 60);
            preview.textContent = slug || 'nama_sesi';
        }

        input.addEventListener('input', update);
        update();
    }

    function initFlashToasts() {
        document.querySelectorAll('.js-flash-message').forEach((el) => {
            const msg = el.getAttribute('data-message');
            const cat = el.getAttribute('data-category') || 'info';
            if (msg && (cat === 'success' || cat === 'info')) {
                showToast(msg, cat);
                el.remove();
            }
        });
    }

    function initReloadButtons() {
        document.querySelectorAll('[data-reload-page]').forEach((btn) => {
            btn.addEventListener('click', () => window.location.reload());
        });
    }

    function registerServiceWorker() {
        if ('serviceWorker' in navigator) {
            window.addEventListener('load', async () => {
                try {
                    const regs = await navigator.serviceWorker.getRegistrations();
                    await Promise.all(
                        regs
                            .filter((reg) => reg.scope && reg.scope.includes('/static/'))
                            .map((reg) => reg.unregister())
                    );
                    await navigator.serviceWorker.register('/service-worker.js', { scope: '/' });
                } catch (_) {}
            });
        }
    }

    document.addEventListener('DOMContentLoaded', () => {
        initThemeToggle();
        initCountdowns();
        initGenericCopyButtons();
        initPrivateModal();
        initNewSessionSlugPreview();
        initFlashToasts();
        initReloadButtons();
        registerServiceWorker();
    });

    return {
        getCsrfToken,
        showToast,
        copyText,
        formatBytes,
        formatRemainingSeconds,
    };
})();
