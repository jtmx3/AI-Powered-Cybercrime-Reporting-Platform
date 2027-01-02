// WATHIQ — Chatbot Media Helpers (Native MediaRecorder + Mic Picker + WAV Export + DB Upload)

const state = {
    mediaRecorder: null,
    mediaStream: null,
    audioContext: null,
    analyser: null,
    levelRaf: null,
    timerInterval: null,
    chunks: [],
    startedAt: 0,
    shouldSave: false,
    mimeType: "audio/webm",
    dotNetRef: null,
    clips: new Map(),         // clipId -> objectUrl
    recordedBlobs: new Map(), // clipId -> { blob, fileName, durationSeconds, mimeType }
    cleanups: [],
    lastLevelSent: 0
};

function pickRecorderMimeType() {
    if (typeof MediaRecorder === "undefined" || typeof MediaRecorder.isTypeSupported !== "function") {
        return "";
    }
    const candidates = [
        "audio/webm;codecs=opus",
        "audio/webm",
        "audio/mp4",
        "audio/ogg;codecs=opus"
    ];
    for (const type of candidates) {
        if (MediaRecorder.isTypeSupported(type)) return type;
    }
    return "";
}

function extensionForMime(mimeType) {
    const clean = (mimeType || "").toLowerCase();
    if (clean.includes("wav")) return ".wav";
    if (clean.includes("ogg")) return ".ogg";
    if (clean.includes("mp4") || clean.includes("m4a")) return ".m4a";
    if (clean.includes("mpeg") || clean.includes("mp3")) return ".mp3";
    return ".webm";
}

function forwardToInput(files, inputId, defaultPrefix) {
    if (!files || files.length === 0) return false;
    const input = document.getElementById(inputId);
    if (!input) return false;

    const dt = new DataTransfer();
    for (const f of files) {
        if (f.name) {
            dt.items.add(f);
        } else {
            const ext = f.type === "image/png" ? "png" : f.type === "image/webp" ? "webp" : "jpg";
            dt.items.add(new File([f], `${defaultPrefix}-${Date.now()}.${ext}`, { type: f.type || "image/png" }));
        }
    }
    input.files = dt.files;
    input.dispatchEvent(new Event("change", { bubbles: true }));
    return true;
}

function forwardDroppedFiles(fileList, imageInputId, audioInputId, pdfInputId) {
    if (!fileList || fileList.length === 0) return false;
    const files = Array.from(fileList);

    const images = files.filter((f) =>
        f && (f.type === "image/png" || f.type === "image/jpeg" || f.type === "image/webp" || /\.(png|jpe?g|webp)$/i.test(f.name || ""))
    );
    const audios = files.filter((f) =>
        f && (f.type.startsWith("audio/") || /\.(mp3|wav|m4a|ogg|oga|webm)$/i.test(f.name || ""))
    );
    const pdfs = files.filter((f) =>
        f && (f.type === "application/pdf" || /\.pdf$/i.test(f.name || ""))
    );

    let ok = false;
    if (images.length > 0) ok = forwardToInput(images, imageInputId, "screenshot") || ok;
    if (audios.length > 0) ok = forwardToInput(audios, audioInputId, "audio") || ok;
    if (pdfs.length > 0) ok = forwardToInput(pdfs, pdfInputId, "document") || ok;
    return ok;
}

export function createFileObjectUrl(inputId, fileIndex) {
    const input = document.getElementById(inputId);
    if (!input || !input.files || fileIndex < 0 || fileIndex >= input.files.length) {
        return { clipId: "", objectUrl: "" };
    }
    const file = input.files[fileIndex];
    if (!file) return { clipId: "", objectUrl: "" };

    const clipId = `file-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const objectUrl = URL.createObjectURL(file);
    state.clips.set(clipId, objectUrl);
    return { clipId, objectUrl };
}

export function initChatHelpers(dropZoneSelector, imageInputId, audioInputId, pdfInputId, textareaId, dotNetRef) {
    cleanupDomListeners();
    state.dotNetRef = dotNetRef;

    const dropZone = document.querySelector(dropZoneSelector);
    if (dropZone) {
        const onFilePickerClick = (event) => {
            const trigger = event.target instanceof Element
                ? event.target.closest("[data-chat-file-input]")
                : null;
            if (!trigger || !dropZone.contains(trigger)) return;

            event.preventDefault();
            event.stopPropagation();
            if (trigger.disabled) return;

            const input = document.getElementById(trigger.dataset.chatFileInput);
            if (!input || input.disabled) return;
            input.value = "";
            input.click();
        };
        dropZone.addEventListener("click", onFilePickerClick);
        state.cleanups.push(() => dropZone.removeEventListener("click", onFilePickerClick));

        let dragDepth = 0;

        const onDragEnter = (e) => {
            if (!e.dataTransfer || !Array.from(e.dataTransfer.types || []).includes("Files")) return;
            e.preventDefault();
            dragDepth++;
            dropZone.classList.add("is-dragover");
        };
        const onDragOver = (e) => {
            if (!e.dataTransfer || !Array.from(e.dataTransfer.types || []).includes("Files")) return;
            e.preventDefault();
            e.dataTransfer.dropEffect = "copy";
        };
        const onDragLeave = () => {
            dragDepth = Math.max(0, dragDepth - 1);
            if (dragDepth === 0) dropZone.classList.remove("is-dragover");
        };
        const onDrop = (e) => {
            e.preventDefault();
            dragDepth = 0;
            dropZone.classList.remove("is-dragover");
            if (e.dataTransfer?.files?.length) {
                forwardDroppedFiles(e.dataTransfer.files, imageInputId, audioInputId, pdfInputId);
            }
        };

        dropZone.addEventListener("dragenter", onDragEnter);
        dropZone.addEventListener("dragover", onDragOver);
        dropZone.addEventListener("dragleave", onDragLeave);
        dropZone.addEventListener("drop", onDrop);

        state.cleanups.push(() => {
            dropZone.removeEventListener("dragenter", onDragEnter);
            dropZone.removeEventListener("dragover", onDragOver);
            dropZone.removeEventListener("dragleave", onDragLeave);
            dropZone.removeEventListener("drop", onDrop);
        });
    }

    const textarea = document.getElementById(textareaId);
    if (textarea) {
        const autoResize = () => {
            textarea.style.height = "auto";
            textarea.style.height = `${Math.min(textarea.scrollHeight, 140)}px`;
        };
        const onPaste = (e) => {
            const items = e.clipboardData?.files;
            if (items && items.length > 0 && forwardDroppedFiles(items, imageInputId, audioInputId, pdfInputId)) {
                e.preventDefault();
            }
        };
        const onKeyDown = (e) => {
            if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
                const form = textarea.closest("form");
                const submitBtn = form?.querySelector('button[type="submit"]');
                if (form && submitBtn && !submitBtn.disabled) {
                    e.preventDefault();
                    form.requestSubmit();
                }
            }
        };

        textarea.addEventListener("input", autoResize);
        textarea.addEventListener("paste", onPaste);
        textarea.addEventListener("keydown", onKeyDown);
        autoResize();

        state.cleanups.push(() => {
            textarea.removeEventListener("input", autoResize);
            textarea.removeEventListener("paste", onPaste);
            textarea.removeEventListener("keydown", onKeyDown);
        });
    }
}

export function resetTextareaHeight(textareaId) {
    const textarea = document.getElementById(textareaId);
    if (textarea) textarea.style.height = "auto";
}

export function scrollToBottom(selector) {
    const el = document.querySelector(selector);
    if (!el) return;
    requestAnimationFrame(() => {
        el.scrollTo({ top: el.scrollHeight, behavior: "smooth" });
    });
}

function encodeWavFromAudioBuffer(audioBuffer) {
    const numChannels = audioBuffer.numberOfChannels || 1;
    const inputRate = audioBuffer.sampleRate || 48000;
    const length = audioBuffer.length;
    const mono = new Float32Array(length);

    if (numChannels === 1) {
        mono.set(audioBuffer.getChannelData(0));
    } else {
        const ch0 = audioBuffer.getChannelData(0);
        const ch1 = audioBuffer.getChannelData(1);
        for (let i = 0; i < length; i++) {
            mono[i] = (ch0[i] + ch1[i]) * 0.5;
        }
    }

    const targetRate = inputRate > 16000 ? 16000 : inputRate;
    let samples = mono;
    if (inputRate > targetRate) {
        const ratio = inputRate / targetRate;
        const outLen = Math.max(1, Math.round(length / ratio));
        samples = new Float32Array(outLen);
        let outIdx = 0;
        let inIdx = 0;
        while (outIdx < outLen) {
            const nextIn = Math.min(length, Math.round((outIdx + 1) * ratio));
            let sum = 0;
            let count = 0;
            for (let i = inIdx; i < nextIn; i++) {
                sum += mono[i];
                count++;
            }
            samples[outIdx++] = count > 0 ? sum / count : 0;
            inIdx = nextIn;
        }
    }

    const dataBytes = samples.length * 2;
    const buffer = new ArrayBuffer(44 + dataBytes);
    const view = new DataView(buffer);
    const writeStr = (off, s) => {
        for (let i = 0; i < s.length; i++) view.setUint8(off + i, s.charCodeAt(i));
    };

    writeStr(0, "RIFF");
    view.setUint32(4, 36 + dataBytes, true);
    writeStr(8, "WAVE");
    writeStr(12, "fmt ");
    view.setUint32(16, 16, true);
    view.setUint16(20, 1, true);
    view.setUint16(22, 1, true);
    view.setUint32(24, targetRate, true);
    view.setUint32(28, targetRate * 2, true);
    view.setUint16(32, 2, true);
    view.setUint16(34, 16, true);
    writeStr(36, "data");
    view.setUint32(40, dataBytes, true);

    let offset = 44;
    for (let i = 0; i < samples.length; i++) {
        const clamped = Math.max(-1, Math.min(1, samples[i]));
        view.setInt16(offset, clamped < 0 ? clamped * 0x8000 : clamped * 0x7FFF, true);
        offset += 2;
    }

    return {
        blob: new Blob([view], { type: "audio/wav" }),
        durationSeconds: Math.max(1, Math.round(samples.length / targetRate))
    };
}

async function listAudioInputsInternal() {
    if (!navigator.mediaDevices?.enumerateDevices) return [];
    try {
        const devices = await navigator.mediaDevices.enumerateDevices();
        return devices
            .filter((d) => d.kind === "audioinput")
            .map((d, i) => ({
                deviceId: d.deviceId,
                label: d.label || `ميكروفون ${i + 1}`
            }));
    } catch {
        return [];
    }
}

export async function startVoiceRecording(dotNetRef, preferredDeviceId) {
    state.dotNetRef = dotNetRef;

    if (!navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === "undefined") {
        return {
            started: false,
            error: "المتصفح لا يدعم التسجيل الصوتي أو لا يعمل ضمن اتصال آمن.",
            activeDeviceId: "",
            devices: []
        };
    }

    await stopVoiceRecording(false);

    let stream;
    try {
        const audioConstraint = preferredDeviceId
            ? { deviceId: { exact: preferredDeviceId } }
            : true;
        stream = await navigator.mediaDevices.getUserMedia({ audio: audioConstraint });
    } catch (err) {
        // Fallback to default audio device if a specific deviceId failed
        if (preferredDeviceId) {
            try {
                stream = await navigator.mediaDevices.getUserMedia({ audio: true });
            } catch (err2) {
                err = err2;
            }
        }
        if (!stream) {
            const denied = err && (err.name === "NotAllowedError" || err.name === "PermissionDeniedError");
            return {
                started: false,
                error: denied
                    ? "تم رفض إذن الميكروفون. اسمح بالوصول من إعدادات المتصفح."
                    : "تعذر الوصول إلى الميكروفون. تأكد من توصيله وعدم استخدامه في تطبيق آخر.",
                activeDeviceId: "",
                devices: []
            };
        }
    }

    const activeTrack = stream.getAudioTracks()[0];
    const activeDeviceId = activeTrack?.getSettings?.()?.deviceId || preferredDeviceId || "";
    const devices = await listAudioInputsInternal();

    state.mediaStream = stream;
    state.chunks = [];
    state.shouldSave = false;
    state.startedAt = Date.now();

    const preferredMime = pickRecorderMimeType();
    const recorder = new MediaRecorder(stream, preferredMime ? { mimeType: preferredMime } : undefined);
    state.mimeType = recorder.mimeType || preferredMime || "audio/webm";
    state.mediaRecorder = recorder;

    recorder.ondataavailable = (event) => {
        if (event.data && event.data.size > 0) {
            state.chunks.push(event.data);
        }
    };

    recorder.onstop = async () => {
        const shouldSave = state.shouldSave;
        const elapsedSeconds = Math.max(1, Math.round((Date.now() - state.startedAt) / 1000));
        const recordedMime = state.mimeType || "audio/webm";
        const recordedChunks = state.chunks.slice();
        const ref = state.dotNetRef;

        releaseRecordingResources();

        if (!shouldSave || recordedChunks.length === 0 || !ref) {
            if (shouldSave && ref) {
                ref.invokeMethodAsync(
                    "OnVoiceRecordingFailed",
                    "لم يُلتقط صوت كافٍ في التسجيل. حاول التحدث لمدة ثانية على الأقل."
                ).catch(() => {});
            }
            return;
        }

        const rawBlob = new Blob(recordedChunks, { type: recordedMime });
        let finalBlob = rawBlob;
        let finalMime = recordedMime.split(";")[0] || "audio/webm";
        let durationSeconds = elapsedSeconds;

        // Try converting to standard seekable PCM WAV for guaranteed duration & playback everywhere.
        try {
            const AudioCtx = window.AudioContext || window.webkitAudioContext;
            if (AudioCtx) {
                const decodeCtx = new AudioCtx();
                try {
                    const arrayBuf = await rawBlob.arrayBuffer();
                    const audioBuf = await decodeCtx.decodeAudioData(arrayBuf.slice(0));
                    const wav = encodeWavFromAudioBuffer(audioBuf);
                    finalBlob = wav.blob;
                    finalMime = "audio/wav";
                    durationSeconds = wav.durationSeconds || elapsedSeconds;
                } finally {
                    try { await decodeCtx.close(); } catch { }
                }
            }
        } catch {
            // Keep original MediaRecorder blob intact if browser cannot decode its own container.
            finalBlob = rawBlob;
            finalMime = recordedMime.split(";")[0] || "audio/webm";
        }

        const clipId = `voice-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
        const ext = extensionForMime(finalMime);
        const fileName = `voice-${Date.now()}${ext}`;
        const objectUrl = URL.createObjectURL(finalBlob);

        state.clips.set(clipId, objectUrl);
        state.recordedBlobs.set(clipId, {
            blob: finalBlob,
            fileName,
            durationSeconds,
            mimeType: finalMime
        });

        ref.invokeMethodAsync(
            "OnVoiceRecordingCompleted",
            clipId,
            objectUrl,
            durationSeconds,
            finalMime,
            fileName,
            finalBlob.size
        ).catch(() => {});
    };

    recorder.start(250);

    state.timerInterval = setInterval(() => {
        const elapsed = Math.floor((Date.now() - state.startedAt) / 1000);
        if (state.dotNetRef) {
            state.dotNetRef.invokeMethodAsync("OnVoiceRecordingTick", elapsed).catch(() => {});
        }
        if (elapsed >= 180) {
            stopVoiceRecording(true);
        }
    }, 500);

    // Read-only AnalyserNode for live visual level bars (never connects to destination).
    try {
        const AudioCtx = window.AudioContext || window.webkitAudioContext;
        if (AudioCtx) {
            const audioContext = new AudioCtx();
            if (audioContext.state === "suspended") {
                audioContext.resume().catch(() => {});
            }
            const source = audioContext.createMediaStreamSource(stream);
            const analyser = audioContext.createAnalyser();
            analyser.fftSize = 256;
            source.connect(analyser);

            state.audioContext = audioContext;
            state.analyser = analyser;

            const timeData = new Uint8Array(analyser.fftSize);
            const pollLevel = () => {
                if (!state.analyser) return;
                state.analyser.getByteTimeDomainData(timeData);
                let maxDev = 0;
                for (let i = 0; i < timeData.length; i++) {
                    const dev = Math.abs(timeData[i] - 128);
                    if (dev > maxDev) maxDev = dev;
                }
                const level = Math.min(100, Math.round((maxDev / 64) * 100));
                const now = performance.now();
                if (now - state.lastLevelSent >= 110 && state.dotNetRef) {
                    state.lastLevelSent = now;
                    state.dotNetRef.invokeMethodAsync("OnVoiceAudioLevel", level).catch(() => {});
                }
                state.levelRaf = requestAnimationFrame(pollLevel);
            };
            state.levelRaf = requestAnimationFrame(pollLevel);
        }
    } catch { }

    return {
        started: true,
        error: "",
        activeDeviceId,
        devices
    };
}

export async function stopVoiceRecording(save) {
    state.shouldSave = !!save;
    if (state.mediaRecorder && state.mediaRecorder.state !== "inactive") {
        try {
            if (save && typeof state.mediaRecorder.requestData === "function") {
                state.mediaRecorder.requestData();
            }
        } catch { }
        try {
            state.mediaRecorder.stop();
            return;
        } catch { }
    }
    releaseRecordingResources();
}

export async function uploadRecordedClip(clipId, conversationId, messageId, antiForgeryField, antiForgeryValue) {
    const entry = state.recordedBlobs.get(clipId);
    if (!entry || !entry.blob) {
        return { ok: false, id: "", error: "التسجيل الصوتي غير متاح للرفع." };
    }

    const formData = new FormData();
    if (antiForgeryField && antiForgeryValue) {
        formData.append(antiForgeryField, antiForgeryValue);
    }
    formData.append("file", entry.blob, entry.fileName);
    formData.append("durationSeconds", String(entry.durationSeconds || 1));

    try {
        const response = await fetch(`/api/intake-attachments/${conversationId}/${messageId}`, {
            method: "POST",
            credentials: "same-origin",
            body: formData
        });

        const payload = await response.json().catch(() => ({}));
        if (!response.ok) {
            return {
                ok: false,
                id: "",
                error: payload?.error || "تعذر حفظ التسجيل الصوتي في قاعدة البيانات."
            };
        }

        // Uploaded cleanly to DB; release temporary client blob copy.
        revokeClip(clipId);
        return {
            ok: true,
            id: payload?.id || "",
            originalFileName: payload?.originalFileName || entry.fileName,
            contentType: payload?.contentType || entry.mimeType,
            fileSizeBytes: payload?.fileSizeBytes || entry.blob.size,
            durationSeconds: payload?.durationSeconds || entry.durationSeconds,
            error: ""
        };
    } catch {
        return { ok: false, id: "", error: "انقطع الاتصال أثناء حفظ التسجيل الصوتي." };
    }
}

export function revokeClip(clipId) {
    if (!clipId) return;
    const url = state.clips.get(clipId);
    if (url) {
        URL.revokeObjectURL(url);
        state.clips.delete(clipId);
    }
    state.recordedBlobs.delete(clipId);
}

function releaseRecordingResources() {
    if (state.timerInterval) {
        clearInterval(state.timerInterval);
        state.timerInterval = null;
    }
    if (state.levelRaf) {
        cancelAnimationFrame(state.levelRaf);
        state.levelRaf = null;
    }
    if (state.audioContext) {
        try { state.audioContext.close(); } catch { }
        state.audioContext = null;
        state.analyser = null;
    }
    if (state.mediaStream) {
        state.mediaStream.getTracks().forEach((t) => {
            try { t.stop(); } catch { }
        });
        state.mediaStream = null;
    }
    state.mediaRecorder = null;
    state.chunks = [];
}

function cleanupDomListeners() {
    while (state.cleanups.length > 0) {
        try { state.cleanups.pop()(); } catch { }
    }
}

export function disposeChatHelpers() {
    stopVoiceRecording(false);
    cleanupDomListeners();
    for (const url of state.clips.values()) {
        try { URL.revokeObjectURL(url); } catch { }
    }
    state.clips.clear();
    state.recordedBlobs.clear();
    state.dotNetRef = null;
}
