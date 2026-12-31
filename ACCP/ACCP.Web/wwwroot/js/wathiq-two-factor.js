(() => {
    const keyButton = document.getElementById('copy-key');
    if (keyButton) {
        keyButton.hidden = false;
        keyButton.addEventListener('click', async () => {
            const field = document.getElementById('setup-key');
            const status = document.getElementById('copy-status');
            if (!field) {
                return;
            }

            try {
                await navigator.clipboard.writeText(field.value);
                if (status) {
                    status.textContent = 'تم النسخ.';
                }
            } catch {
                field.focus();
                field.select();
                if (status) {
                    status.textContent = 'المفتاح محدد؛ انسخه يدويًا.';
                }
            }
        });
    }

    const downloadButton = document.getElementById('download-recovery');
    if (downloadButton) {
        const codeNodes = document.querySelectorAll('#recovery-codes code');
        if (codeNodes.length > 0) {
            downloadButton.hidden = false;
            downloadButton.addEventListener('click', () => {
                const codes = Array.from(codeNodes, item => item.textContent.trim());
                const text =
                    'WATHIQ - Two-factor recovery codes\nKeep private. Each code can be used once.\n\n' +
                    codes.join('\n') +
                    '\n';
                const url = URL.createObjectURL(new Blob([text], { type: 'text/plain;charset=utf-8' }));
                const link = document.createElement('a');
                link.href = url;
                link.download = 'WATHIQ-recovery-codes.txt';
                document.body.appendChild(link);
                link.click();
                link.remove();
                setTimeout(() => URL.revokeObjectURL(url), 1000);
                const status = document.getElementById('download-status');
                if (status) {
                    status.textContent = 'بدأ تنزيل الملف.';
                }
            });
        }
    }
})();
