<?php
/** Secure file manager JS — included inside file-manager.php script block */
?>
    const secureApiBase = <?php echo json_encode($secureApiBase, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT); ?>;
    const sfmCsrfToken = <?php echo json_encode($csrfToken, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT); ?>;
    const activeSecureFolderId = <?php echo (int) $secureFolderId; ?>;

    const enableSecureSharing = document.getElementById('enableSecureSharing');
    const secureSharingFields = document.getElementById('secureSharingFields');
    const createFolderStaffSearch = document.getElementById('createFolderStaffSearch');
    const sharingPrivateRadio = document.getElementById('sharingPrivateRadio');
    const sfmRegenerateCodesBtn = document.getElementById('sfmRegenerateCodesBtn');
    const sfmSendPasscodesBtn = document.getElementById('sfmSendPasscodesBtn');
    const sfmCodesPanel = document.getElementById('sfmCodesPanel');
    const securePasscodeModal = document.getElementById('securePasscodeModal');
    const securePasscodeOverlay = document.getElementById('securePasscodeOverlay');
    const securePasscodePanel = document.getElementById('securePasscodePanel');
    const securePasscodeInput = document.getElementById('securePasscodeInput');
    const securePasscodeError = document.getElementById('securePasscodeError');
    const securePasscodeCancel = document.getElementById('securePasscodeCancel');
    const securePasscodeSubmit = document.getElementById('securePasscodeSubmit');

    let pendingSecureFileId = 0;
    let pendingSecureAction = 'download';
    let pendingSecureItemName = '';
    let pendingSecureItemExt = '';
    let currentSecureFileId = 0;

    enableSecureSharing?.addEventListener('change', () => {
        secureSharingFields?.classList.toggle('hidden', !enableSecureSharing.checked);
    });

    createFolderStaffSearch?.addEventListener('input', () => {
        const term = (createFolderStaffSearch.value || '').trim().toLowerCase();
        document.querySelectorAll('.create-folder-staff-option').forEach((el) => {
            const hay = (el.getAttribute('data-search') || '').toLowerCase();
            el.classList.toggle('hidden', term !== '' && !hay.includes(term));
        });
    });

    function renderCodesPanel(recipients) {
        if (!sfmCodesPanel) return;
        if (!recipients || recipients.length === 0) {
            sfmCodesPanel.classList.add('hidden');
            sfmCodesPanel.innerHTML = '';
            return;
        }
        let html = '<strong class="block mb-2">Per-staff codes (share manually or use Send passcode emails):</strong><ul class="space-y-1">';
        recipients.forEach((r) => {
            html += '<li><span class="text-zinc-300">' + escapeHtml(r.username || '') + '</span>: <code class="text-amber-200">' + escapeHtml(r.code || '') + '</code></li>';
        });
        html += '</ul>';
        sfmCodesPanel.innerHTML = html;
        sfmCodesPanel.classList.remove('hidden');
    }

    function escapeHtml(s) {
        return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
    }

    async function sfmPost(endpoint, body) {
        const fd = new FormData();
        Object.keys(body).forEach((k) => fd.append(k, body[k]));
        fd.append('csrf_token', sfmCsrfToken);
        const res = await fetch(secureApiBase + '/' + endpoint, { method: 'POST', body: fd, credentials: 'same-origin' });
        return res.json();
    }

    sfmRegenerateCodesBtn?.addEventListener('click', async () => {
        if (activeSecureFolderId <= 0) return;
        sfmRegenerateCodesBtn.disabled = true;
        try {
            const data = await sfmPost('regenerate-codes.php', { folder_id: String(activeSecureFolderId) });
            if (data.status === 'success') {
                renderCodesPanel(data.recipients || []);
                alert(data.message || 'Codes generated.');
            } else {
                alert(data.message || 'Failed to generate codes.');
            }
        } catch (e) {
            alert('Request failed.');
        }
        sfmRegenerateCodesBtn.disabled = false;
    });

    sfmSendPasscodesBtn?.addEventListener('click', async () => {
        if (activeSecureFolderId <= 0) return;
        if (!confirm('Send passcode emails to all selected staff?')) return;
        sfmSendPasscodesBtn.disabled = true;
        try {
            const data = await sfmPost('send-passcodes.php', { folder_id: String(activeSecureFolderId) });
            alert(data.message || (data.status === 'success' ? 'Emails sent.' : 'Failed.'));
            if (data.status === 'success') {
                sfmCodesPanel?.classList.add('hidden');
            }
        } catch (e) {
            alert('Request failed.');
        }
        sfmSendPasscodesBtn.disabled = false;
    });

    function openSecurePasscodeModal(fileId, action, itemName, itemExt) {
        pendingSecureFileId = fileId;
        pendingSecureAction = action;
        pendingSecureItemName = itemName;
        pendingSecureItemExt = itemExt;
        if (securePasscodeInput) securePasscodeInput.value = '';
        securePasscodeError?.classList.add('hidden');
        securePasscodeModal?.classList.remove('modal-hidden');
    }

    function closeSecurePasscodeModal() {
        securePasscodeModal?.classList.add('modal-hidden');
        pendingSecureFileId = 0;
    }

    securePasscodeCancel?.addEventListener('click', closeSecurePasscodeModal);
    securePasscodeOverlay?.addEventListener('click', closeSecurePasscodeModal);

    securePasscodeSubmit?.addEventListener('click', async () => {
        const code = (securePasscodeInput?.value || '').trim();
        if (!/^\d{6}$/.test(code) || activeSecureFolderId <= 0) {
            if (securePasscodeError) {
                securePasscodeError.textContent = 'Enter a valid 6-digit code.';
                securePasscodeError.classList.remove('hidden');
            }
            return;
        }
        securePasscodeSubmit.disabled = true;
        try {
            const data = await sfmPost('verify-passcode.php', { folder_id: String(activeSecureFolderId), passcode: code });
            if (data.status === 'success') {
                closeSecurePasscodeModal();
                if (pendingSecureFileId > 0) {
                    await streamSecureFile(pendingSecureFileId, pendingSecureAction, pendingSecureItemName, pendingSecureItemExt);
                }
            } else {
                if (securePasscodeError) {
                    securePasscodeError.textContent = data.message || 'Invalid code.';
                    securePasscodeError.classList.remove('hidden');
                }
            }
        } catch (e) {
            if (securePasscodeError) {
                securePasscodeError.textContent = 'Verification failed.';
                securePasscodeError.classList.remove('hidden');
            }
        }
        securePasscodeSubmit.disabled = false;
    });

    async function streamSecureFile(fileId, action, itemName, itemExt) {
        const inline = action === 'preview' || action === 'open' ? '1' : '0';
        const url = secureApiBase + '/download.php?file_id=' + encodeURIComponent(fileId) + '&inline=' + inline;
        const res = await fetch(url, { credentials: 'same-origin' });
        if (res.status === 403) {
            openSecurePasscodeModal(fileId, action, itemName, itemExt);
            return;
        }
        if (!res.ok) {
            alert('Unable to decrypt file.');
            return;
        }
        const blob = await res.blob();
        const blobUrl = URL.createObjectURL(blob);
        if (action === 'open') {
            window.open(blobUrl, '_blank', 'noopener');
        } else if (action === 'preview') {
            currentPreviewUrl = blobUrl;
            currentPreviewName = itemName;
            openFilePreviewModal(itemName, blobUrl, itemExt);
        } else {
            const link = document.createElement('a');
            link.href = blobUrl;
            link.download = itemName || 'download';
            document.body.appendChild(link);
            link.click();
            document.body.removeChild(link);
        }
        setTimeout(() => URL.revokeObjectURL(blobUrl), 60000);
    }

    function handleSecureItemOpen(item, action) {
        const fileId = parseInt(item.getAttribute('data-secure-file-id') || '0', 10);
        const isLocked = item.getAttribute('data-is-locked') === '1';
        const itemName = item.getAttribute('data-item-name') || '';
        const itemExt = (item.getAttribute('data-item-extension') || '').toLowerCase();
        if (fileId <= 0) return false;
        if (isLocked) {
            openSecurePasscodeModal(fileId, action, itemName, itemExt);
            return true;
        }
        streamSecureFile(fileId, action, itemName, itemExt);
        return true;
    }
