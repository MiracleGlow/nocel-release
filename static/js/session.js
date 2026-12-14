/* ==========================================================================
   Nocel — Session Workspace Controller
   ========================================================================== */

(function () {
    'use strict';

    document.addEventListener('DOMContentLoaded', () => {
        const root = document.getElementById('sessionWorkspace');
        if (!root || !window.Nocel) return;

        const UPLOAD_URL = root.dataset.uploadUrl;
        const STORAGE_URL = root.dataset.storageUrl;
        const SYNC_URL = root.dataset.syncUrl;
        const QR_URL = root.dataset.qrUrl;
        const MAX_STORAGE = parseInt(root.dataset.maxStorage || '0', 10);
        const MAX_NOTE_LENGTH = parseInt(root.dataset.maxNoteLength || '100000', 10);
        let currentUsedBytes = parseInt(root.dataset.usedBytes || '0', 10);
        let currentFingerprint = root.dataset.fingerprint || '';

        // ------------------------------------------------------------------
        // 1. Storage Donut Ring & Popover
        // ------------------------------------------------------------------
        function getStorageColor(pct) {
            if (pct >= 90) return '#ef4444';
            if (pct >= 70) return '#f59e0b';
            return '#10b981';
        }

        function drawPie(canvas, percentage, size, lineWidth) {
            if (!canvas) return;
            const ctx = canvas.getContext('2d');
            const dpr = window.devicePixelRatio || 1;
            canvas.width = size * dpr;
            canvas.height = size * dpr;
            canvas.style.width = size + 'px';
            canvas.style.height = size + 'px';
            ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

            const cx = size / 2;
            const cy = size / 2;
            const radius = (size / 2) - lineWidth;
            const startAngle = -Math.PI / 2;
            const clamped = Math.max(0, Math.min(100, percentage));
            const endAngle = startAngle + (2 * Math.PI * (clamped / 100));
            const isDark = document.documentElement.getAttribute('data-theme') === 'dark';

            ctx.clearRect(0, 0, size, size);

            ctx.beginPath();
            ctx.arc(cx, cy, radius, 0, 2 * Math.PI);
            ctx.strokeStyle = isDark ? 'rgba(148, 163, 184, 0.22)' : '#e2e8f0';
            ctx.lineWidth = lineWidth;
            ctx.stroke();

            if (clamped > 0) {
                ctx.beginPath();
                ctx.arc(cx, cy, radius, startAngle, endAngle);
                ctx.strokeStyle = getStorageColor(clamped);
                ctx.lineWidth = lineWidth;
                ctx.lineCap = 'round';
                ctx.stroke();
            }
        }

        const pieWrapper = document.getElementById('storagePieWrapper');
        const storagePopup = document.getElementById('storagePopup');

        function renderStorageUI(data) {
            if (!pieWrapper) return;
            const pct = parseFloat(data.percentage || 0);
            currentUsedBytes = parseInt(data.used || 0, 10);
            pieWrapper.dataset.percentage = String(pct);

            drawPie(document.getElementById('storagePieCanvas'), pct, 38, 4);
            drawPie(document.getElementById('storagePieCanvasLarge'), pct, 76, 6);

            const popupPercent = document.getElementById('popupPercent');
            const popupUsed = document.getElementById('popupUsed');
            const popupFree = document.getElementById('popupFree');
            const popupTotal = document.getElementById('popupTotal');

            if (popupPercent) {
                popupPercent.textContent = pct + '%';
                popupPercent.style.color = getStorageColor(pct);
            }
            if (popupUsed) popupUsed.textContent = data.used_human || (data.used_mb + ' MB');
            if (popupFree) popupFree.textContent = data.free_human || (data.free_mb + ' MB');
            if (popupTotal) popupTotal.textContent = data.limit_human || (data.limit_mb + ' MB');
        }

        if (pieWrapper && storagePopup) {
            const initialPct = parseFloat(pieWrapper.dataset.percentage || '0');
            drawPie(document.getElementById('storagePieCanvas'), initialPct, 38, 4);
            drawPie(document.getElementById('storagePieCanvasLarge'), initialPct, 76, 6);
            const popupPercent = document.getElementById('popupPercent');
            if (popupPercent) popupPercent.style.color = getStorageColor(initialPct);

            storagePopup.addEventListener('click', (e) => e.stopPropagation());
            pieWrapper.addEventListener('click', (e) => {
                e.stopPropagation();
                storagePopup.classList.toggle('active');
                if (storagePopup.classList.contains('active')) {
                    const livePct = parseFloat(pieWrapper.dataset.percentage || '0');
                    drawPie(document.getElementById('storagePieCanvasLarge'), livePct, 76, 6);
                }
            });
            pieWrapper.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    pieWrapper.click();
                }
            });

            document.addEventListener('click', (e) => {
                if (!e.target.closest('#storagePieWrapper')) {
                    storagePopup.classList.remove('active');
                }
            });

            // Re-render rings when theme switches
            const themeBtn = document.getElementById('themeToggleBtn');
            if (themeBtn) {
                themeBtn.addEventListener('click', () => {
                    setTimeout(() => {
                        const livePct = parseFloat(pieWrapper.dataset.percentage || '0');
                        drawPie(document.getElementById('storagePieCanvas'), livePct, 38, 4);
                        drawPie(document.getElementById('storagePieCanvasLarge'), livePct, 76, 6);
                    }, 30);
                });
            }
        }

        function refreshStorage() {
            if (!STORAGE_URL) return;
            fetch(STORAGE_URL, { headers: { 'X-Requested-With': 'XMLHttpRequest' } })
                .then((r) => (r.ok ? r.json() : null))
                .then((data) => {
                    if (data) renderStorageUI(data);
                })
                .catch(() => {});
        }

        // ------------------------------------------------------------------
        // 2. Composer Toggle (Note vs Upload Collapse)
        // ------------------------------------------------------------------
        document.querySelectorAll('[data-close-collapse]').forEach((btn) => {
            btn.addEventListener('click', () => {
                const otherId = btn.getAttribute('data-close-collapse');
                const otherEl = document.getElementById(otherId);
                if (otherEl && otherEl.classList.contains('show') && window.bootstrap) {
                    bootstrap.Collapse.getOrCreateInstance(otherEl).hide();
                }
            });
        });

        const addNoteCollapse = document.getElementById('addNoteCollapse');
        const newNoteTextarea = document.getElementById('newNoteContent');
        const noteCharCounter = document.getElementById('noteCharCounter');

        if (addNoteCollapse && newNoteTextarea) {
            addNoteCollapse.addEventListener('shown.bs.collapse', () => {
                newNoteTextarea.focus();
            });
        }

        if (newNoteTextarea && noteCharCounter) {
            const updateCounter = () => {
                const len = newNoteTextarea.value.length;
                noteCharCounter.textContent = `${len.toLocaleString('id-ID')} / ${MAX_NOTE_LENGTH.toLocaleString('id-ID')}`;
                noteCharCounter.classList.toggle('text-danger', len > MAX_NOTE_LENGTH);
            };
            newNoteTextarea.addEventListener('input', updateCounter);
            updateCounter();
        }

        // Ctrl+Enter / Cmd+Enter submits note forms
        document.querySelectorAll('.js-note-textarea').forEach((ta) => {
            ta.addEventListener('keydown', (e) => {
                if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
                    const form = ta.closest('form');
                    if (form && ta.value.trim()) {
                        e.preventDefault();
                        form.requestSubmit ? form.requestSubmit() : form.submit();
                    }
                }
            });
        });

        // ------------------------------------------------------------------
        // 3. Drag & Drop + Multi-File + Clipboard Paste Upload
        // ------------------------------------------------------------------
        const uploadForm = document.getElementById('uploadForm');
        const fileInput = document.getElementById('fileInput');
        const dropzone = document.getElementById('uploadDropzone');
        const queueList = document.getElementById('uploadQueueList');
        const uploadBtn = document.getElementById('uploadBtn');
        const clearQueueBtn = document.getElementById('clearQueueBtn');
        const progressContainer = document.getElementById('uploadProgressContainer');
        const progressFill = document.getElementById('uploadProgressFill');
        const progressText = document.getElementById('uploadProgressText');
        const uploadError = document.getElementById('uploadError');
        const uploadErrorText = document.getElementById('uploadErrorText');
        const globalDragOverlay = document.getElementById('globalDragOverlay');

        let queuedFiles = [];

        function showUploadError(msg) {
            if (!uploadError || !uploadErrorText) return;
            uploadErrorText.textContent = msg;
            uploadError.classList.remove('d-none');
        }

        function hideUploadError() {
            if (uploadError) uploadError.classList.add('d-none');
        }

        function renderQueue() {
            if (!queueList || !uploadBtn) return;
            queueList.innerHTML = '';
            hideUploadError();

            if (!queuedFiles.length) {
                queueList.classList.add('d-none');
                uploadBtn.disabled = true;
                if (clearQueueBtn) clearQueueBtn.classList.add('d-none');
                return;
            }

            let totalBytes = 0;
            queuedFiles.forEach((file, idx) => {
                totalBytes += file.size;
                const row = document.createElement('div');
                row.className = 'upload-queue-item';

                const left = document.createElement('div');
                left.className = 'd-flex align-items-center gap-2 overflow-hidden';
                const icon = document.createElement('i');
                icon.className = 'bi bi-file-earmark text-primary flex-shrink-0';
                const name = document.createElement('span');
                name.className = 'text-truncate fw-medium';
                name.textContent = file.name;
                left.appendChild(icon);
                left.appendChild(name);

                const right = document.createElement('div');
                right.className = 'd-flex align-items-center gap-2 flex-shrink-0';
                const size = document.createElement('span');
                size.className = 'text-muted font-mono small';
                size.textContent = Nocel.formatBytes(file.size);
                const removeBtn = document.createElement('button');
                removeBtn.type = 'button';
                removeBtn.className = 'btn btn-sm btn-ghost py-0 px-1';
                removeBtn.setAttribute('aria-label', 'Hapus dari antrean');
                removeBtn.innerHTML = '<i class="bi bi-x-lg"></i>';
                removeBtn.addEventListener('click', () => {
                    queuedFiles.splice(idx, 1);
                    renderQueue();
                });

                right.appendChild(size);
                right.appendChild(removeBtn);
                row.appendChild(left);
                row.appendChild(right);
                queueList.appendChild(row);
            });

            queueList.classList.remove('d-none');
            if (clearQueueBtn) clearQueueBtn.classList.remove('d-none');

            const remaining = Math.max(0, MAX_STORAGE - currentUsedBytes);
            if (totalBytes > remaining) {
                showUploadError(
                    `Total file (${Nocel.formatBytes(totalBytes)}) melebihi sisa ruang sesi (${Nocel.formatBytes(remaining)}).`
                );
                uploadBtn.disabled = true;
            } else {
                uploadBtn.disabled = false;
            }
        }

        function addFilesToQueue(fileList) {
            const incoming = Array.from(fileList || []).filter((f) => f && f.size >= 0);
            if (!incoming.length) return;
            queuedFiles = queuedFiles.concat(incoming);
            renderQueue();
        }

        function executeUpload(filesToUpload) {
            if (!filesToUpload.length || !UPLOAD_URL) return;

            const totalBytes = filesToUpload.reduce((acc, f) => acc + f.size, 0);
            const remaining = Math.max(0, MAX_STORAGE - currentUsedBytes);
            if (totalBytes > remaining) {
                showUploadError(
                    `Total file (${Nocel.formatBytes(totalBytes)}) melebihi sisa ruang sesi (${Nocel.formatBytes(remaining)}).`
                );
                return;
            }

            const formData = new FormData();
            filesToUpload.forEach((f) => formData.append('file', f, f.name));

            const xhr = new XMLHttpRequest();
            if (uploadBtn) uploadBtn.disabled = true;
            if (fileInput) fileInput.disabled = true;
            hideUploadError();
            if (progressContainer) progressContainer.classList.remove('d-none');
            if (progressFill) progressFill.style.width = '0%';
            if (progressText) progressText.textContent = 'Mengupload... 0%';

            xhr.upload.addEventListener('progress', (evt) => {
                if (evt.lengthComputable) {
                    const pct = Math.round((evt.loaded / evt.total) * 100);
                    if (progressFill) progressFill.style.width = pct + '%';
                    if (progressText) progressText.textContent = `Mengupload ${filesToUpload.length} file... ${pct}%`;
                }
            });

            xhr.addEventListener('load', () => {
                if (fileInput) fileInput.disabled = false;
                if (xhr.status >= 200 && xhr.status < 300) {
                    if (progressFill) progressFill.style.width = '100%';
                    if (progressText) progressText.textContent = 'Upload selesai! Memuat ulang...';
                    window.location.reload();
                } else {
                    if (uploadBtn) uploadBtn.disabled = false;
                    if (progressContainer) progressContainer.classList.add('d-none');
                    try {
                        const resp = JSON.parse(xhr.responseText);
                        showUploadError(resp.error || 'Upload gagal.');
                    } catch (_) {
                        showUploadError('Upload gagal (Status ' + xhr.status + ').');
                    }
                    refreshStorage();
                }
            });

            xhr.addEventListener('error', () => {
                if (uploadBtn) uploadBtn.disabled = false;
                if (fileInput) fileInput.disabled = false;
                if (progressContainer) progressContainer.classList.add('d-none');
                showUploadError('Koneksi gagal saat mengupload. Coba lagi.');
            });

            xhr.open('POST', UPLOAD_URL);
            xhr.setRequestHeader('X-Requested-With', 'XMLHttpRequest');
            xhr.setRequestHeader('X-CSRFToken', Nocel.getCsrfToken());
            xhr.send(formData);
        }

        if (dropzone && fileInput) {
            dropzone.addEventListener('click', () => fileInput.click());
            dropzone.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    fileInput.click();
                }
            });

            ['dragenter', 'dragover'].forEach((evt) => {
                dropzone.addEventListener(evt, (e) => {
                    e.preventDefault();
                    dropzone.classList.add('drag-over');
                });
            });
            ['dragleave', 'drop'].forEach((evt) => {
                dropzone.addEventListener(evt, (e) => {
                    e.preventDefault();
                    dropzone.classList.remove('drag-over');
                });
            });
            dropzone.addEventListener('drop', (e) => {
                if (e.dataTransfer && e.dataTransfer.files) {
                    addFilesToQueue(e.dataTransfer.files);
                }
            });

            fileInput.addEventListener('change', () => {
                addFilesToQueue(fileInput.files);
                fileInput.value = '';
            });
        }

        if (clearQueueBtn) {
            clearQueueBtn.addEventListener('click', () => {
                queuedFiles = [];
                renderQueue();
            });
        }

        if (uploadForm) {
            uploadForm.addEventListener('submit', (e) => {
                e.preventDefault();
                executeUpload(queuedFiles);
            });
        }

        // Global window drag & drop opens upload panel automatically
        let dragDepth = 0;
        window.addEventListener('dragenter', (e) => {
            if (e.dataTransfer && Array.from(e.dataTransfer.types).includes('Files')) {
                dragDepth++;
                if (globalDragOverlay) globalDragOverlay.classList.add('active');
            }
        });
        window.addEventListener('dragleave', () => {
            dragDepth = Math.max(0, dragDepth - 1);
            if (dragDepth === 0 && globalDragOverlay) {
                globalDragOverlay.classList.remove('active');
            }
        });
        window.addEventListener('dragover', (e) => {
            if (e.dataTransfer && Array.from(e.dataTransfer.types).includes('Files')) {
                e.preventDefault();
            }
        });
        window.addEventListener('drop', (e) => {
            dragDepth = 0;
            if (globalDragOverlay) globalDragOverlay.classList.remove('active');
            if (!e.dataTransfer || !e.dataTransfer.files || !e.dataTransfer.files.length) return;
            e.preventDefault();
            const uploadCollapse = document.getElementById('uploadCollapse');
            if (uploadCollapse && window.bootstrap) {
                bootstrap.Collapse.getOrCreateInstance(uploadCollapse).show();
            }
            if (!e.target.closest('#uploadDropzone')) {
                addFilesToQueue(e.dataTransfer.files);
            }
        });

        // Clipboard Paste (Ctrl+V) image/file upload
        document.addEventListener('paste', (e) => {
            const activeTag = (document.activeElement && document.activeElement.tagName || '').toLowerCase();
            if (activeTag === 'input' || activeTag === 'textarea') return;
            const items = e.clipboardData && e.clipboardData.items;
            if (!items) return;

            const pastedFiles = [];
            for (const item of items) {
                if (item.kind === 'file') {
                    const f = item.getAsFile();
                    if (f) {
                        const ext = (f.type && f.type.split('/')[1]) || 'png';
                        const named = f.name && f.name !== 'image.png'
                            ? f
                            : new File([f], `clipboard_${Date.now()}.${ext}`, { type: f.type });
                        pastedFiles.push(named);
                    }
                }
            }
            if (pastedFiles.length) {
                const uploadCollapse = document.getElementById('uploadCollapse');
                if (uploadCollapse && window.bootstrap) {
                    bootstrap.Collapse.getOrCreateInstance(uploadCollapse).show();
                }
                addFilesToQueue(pastedFiles);
                Nocel.showToast(`${pastedFiles.length} file dari clipboard ditambahkan ke antrean upload.`, 'info');
            }
        });

        // ------------------------------------------------------------------
        // 4. Note Actions (Copy, Edit, Cancel)
        // ------------------------------------------------------------------
        document.querySelectorAll('.js-copy-note').forEach((btn) => {
            btn.addEventListener('click', async () => {
                const noteId = btn.dataset.noteId;
                const rawEl = document.getElementById(`note-raw-${noteId}`);
                const text = rawEl ? rawEl.value : '';
                const ok = await Nocel.copyText(text);
                if (ok) {
                    Nocel.showToast('Catatan disalin ke clipboard.', 'success');
                    const icon = btn.querySelector('i');
                    if (icon) {
                        icon.className = 'bi bi-check-lg text-success';
                        setTimeout(() => {
                            icon.className = 'bi bi-clipboard';
                        }, 1500);
                    }
                } else {
                    Nocel.showToast('Gagal menyalin catatan.', 'danger');
                }
            });
        });

        document.querySelectorAll('.js-edit-note').forEach((btn) => {
            btn.addEventListener('click', () => {
                const noteId = btn.dataset.noteId;
                const viewEl = document.getElementById(`note-view-${noteId}`);
                const editEl = document.getElementById(`note-edit-${noteId}`);
                if (viewEl && editEl) {
                    viewEl.classList.add('d-none');
                    editEl.classList.remove('d-none');
                    const ta = editEl.querySelector('textarea');
                    if (ta) {
                        ta.focus();
                        ta.setSelectionRange(ta.value.length, ta.value.length);
                    }
                }
            });
        });

        document.querySelectorAll('.js-cancel-edit').forEach((btn) => {
            btn.addEventListener('click', () => {
                const noteId = btn.dataset.noteId;
                const viewEl = document.getElementById(`note-view-${noteId}`);
                const editEl = document.getElementById(`note-edit-${noteId}`);
                if (viewEl && editEl) {
                    viewEl.classList.remove('d-none');
                    editEl.classList.add('d-none');
                }
            });
        });

        // ------------------------------------------------------------------
        // 5. Custom Delete Confirmation Modal (replaces native confirm())
        // ------------------------------------------------------------------
        const confirmModalEl = document.getElementById('confirmDeleteModal');
        const confirmTitle = document.getElementById('confirmDeleteTitle');
        const confirmMsg = document.getElementById('confirmDeleteMessage');
        const confirmForm = document.getElementById('confirmDeleteForm');

        if (confirmModalEl && confirmForm && window.bootstrap) {
            const confirmModal = bootstrap.Modal.getOrCreateInstance(confirmModalEl);
            document.querySelectorAll('.js-confirm-delete').forEach((btn) => {
                btn.addEventListener('click', () => {
                    confirmForm.action = btn.dataset.deleteAction;
                    if (confirmTitle) confirmTitle.textContent = btn.dataset.deleteTitle || 'Konfirmasi Hapus';
                    if (confirmMsg) confirmMsg.textContent = btn.dataset.deleteMessage || 'Tindakan ini tidak dapat dibatalkan.';
                    confirmModal.show();
                });
            });
        }

        // ------------------------------------------------------------------
        // 6. Image Lightbox Modal
        // ------------------------------------------------------------------
        const lightboxModalEl = document.getElementById('imageLightboxModal');
        const lightboxImg = document.getElementById('lightboxImage');
        const lightboxTitle = document.getElementById('lightboxTitle');
        const lightboxDownload = document.getElementById('lightboxDownload');

        if (lightboxModalEl && lightboxImg && window.bootstrap) {
            const lightboxModal = bootstrap.Modal.getOrCreateInstance(lightboxModalEl);
            document.querySelectorAll('.js-lightbox-trigger').forEach((img) => {
                img.addEventListener('click', () => {
                    lightboxImg.src = img.dataset.fullUrl || img.src;
                    lightboxImg.alt = img.dataset.fileName || '';
                    if (lightboxTitle) lightboxTitle.textContent = img.dataset.fileName || 'Pratinjau Gambar';
                    if (lightboxDownload) lightboxDownload.href = img.dataset.downloadUrl || img.src;
                    lightboxModal.show();
                });
            });
        }

        // ------------------------------------------------------------------
        // 7. Share & QR Modal
        // ------------------------------------------------------------------
        const shareModalEl = document.getElementById('shareSessionModal');
        if (shareModalEl && QR_URL) {
            let qrLoaded = false;
            shareModalEl.addEventListener('show.bs.modal', async () => {
                if (qrLoaded) return;
                const qrWrap = document.getElementById('shareQrContainer');
                const qrImg = document.getElementById('shareQrImage');
                const qrDl = document.getElementById('shareQrDownload');
                const qrSpinner = document.getElementById('shareQrSpinner');
                try {
                    const resp = await fetch(QR_URL, { headers: { 'X-Requested-With': 'XMLHttpRequest' } });
                    if (!resp.ok) throw new Error('QR unavailable');
                    const data = await resp.json();
                    if (!data.qr_b64 || !qrImg) {
                        throw new Error('QR payload empty');
                    }
                    const dataUri = 'data:image/png;base64,' + data.qr_b64;
                    qrImg.src = dataUri;
                    if (qrDl) qrDl.href = dataUri;
                    if (qrWrap) qrWrap.classList.remove('d-none');
                    qrLoaded = true;
                } catch (_) {
                    if (qrSpinner) qrSpinner.textContent = 'QR Code tidak tersedia.';
                } finally {
                    if (qrSpinner && qrLoaded) qrSpinner.classList.add('d-none');
                }
            });
        }

        // ------------------------------------------------------------------
        // 8. Client-Side Filter, Search & Sort inside Session
        // ------------------------------------------------------------------
        const itemsList = document.getElementById('sessionItemsList');
        const filterBtns = document.querySelectorAll('.js-filter-btn');
        const itemSearchInput = document.getElementById('sessionItemSearch');
        const sortToggleBtn = document.getElementById('sortToggleBtn');
        const noFilterMatchEl = document.getElementById('noFilterMatch');

        let activeFilter = 'all';
        let sortNewestFirst = false;

        function applyFilterAndSearch() {
            if (!itemsList) return;
            const query = (itemSearchInput ? itemSearchInput.value : '').trim().toLowerCase();
            const cards = Array.from(itemsList.querySelectorAll('.js-session-item'));
            let visibleCount = 0;

            cards.forEach((card) => {
                const kind = card.dataset.itemType;
                const text = (card.dataset.searchText || '').toLowerCase();
                const matchesType = activeFilter === 'all' || kind === activeFilter;
                const matchesQuery = !query || text.includes(query);
                const show = matchesType && matchesQuery;
                card.classList.toggle('d-none', !show);
                if (show) visibleCount++;
            });

            if (noFilterMatchEl) {
                noFilterMatchEl.classList.toggle('d-none', visibleCount > 0);
            }
        }

        filterBtns.forEach((btn) => {
            btn.addEventListener('click', () => {
                activeFilter = btn.dataset.filter || 'all';
                filterBtns.forEach((b) => b.classList.toggle('active', b === btn));
                applyFilterAndSearch();
            });
        });

        if (itemSearchInput) {
            itemSearchInput.addEventListener('input', applyFilterAndSearch);
        }

        if (sortToggleBtn && itemsList) {
            sortToggleBtn.addEventListener('click', () => {
                sortNewestFirst = !sortNewestFirst;
                const cards = Array.from(itemsList.querySelectorAll('.js-session-item'));
                cards.reverse().forEach((c) => itemsList.appendChild(c));
                const label = sortToggleBtn.querySelector('.js-sort-label');
                const icon = sortToggleBtn.querySelector('i');
                if (label) label.textContent = sortNewestFirst ? 'Terbaru' : 'Terlama';
                if (icon) icon.className = sortNewestFirst ? 'bi bi-sort-down' : 'bi bi-sort-up';
            });
        }

        // ------------------------------------------------------------------
        // 9. Lightweight Live Sync Polling (Cross-Device Updates)
        // ------------------------------------------------------------------
        const syncBanner = document.getElementById('syncBanner');
        const syncReloadBtn = document.getElementById('syncReloadBtn');

        if (syncReloadBtn) {
            syncReloadBtn.addEventListener('click', () => window.location.reload());
        }

        if (SYNC_URL && currentFingerprint) {
            let consecutiveErrors = 0;
            const syncTimer = setInterval(async () => {
                if (document.hidden) return;
                try {
                    const resp = await fetch(SYNC_URL, {
                        headers: { 'X-Requested-With': 'XMLHttpRequest' },
                        cache: 'no-store',
                    });
                    if (resp.status === 404 || resp.status === 403) {
                        clearInterval(syncTimer);
                        Nocel.showToast('Sesi ini telah berakhir atau dihapus.', 'warning');
                        return;
                    }
                    if (!resp.ok) {
                        consecutiveErrors++;
                        if (consecutiveErrors >= 5) clearInterval(syncTimer);
                        return;
                    }
                    consecutiveErrors = 0;
                    const data = await resp.json();
                    if (data.storage) renderStorageUI(data.storage);
                    if (data.fingerprint && data.fingerprint !== currentFingerprint) {
                        if (syncBanner) {
                            syncBanner.classList.remove('d-none');
                        }
                    }
                } catch (_) {
                    consecutiveErrors++;
                    if (consecutiveErrors >= 5) clearInterval(syncTimer);
                }
            }, 8000);
        }
    });
})();
