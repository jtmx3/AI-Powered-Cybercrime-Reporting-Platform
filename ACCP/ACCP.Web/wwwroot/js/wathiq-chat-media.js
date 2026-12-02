// WATHIQ — Chatbot Media Helpers (Image/Audio/PDF Upload Previews, Voice Recording & Arabic STT)

const state = {
    mediaRecorder: null,
    mediaStream: null,
    audioContext: null,
    analyser: null,
    levelRaf: null,
    timerInterval: null,
    recognition: null,
    chunks: [],
    startedAt: 0,
    shouldSave: false,
    mimeType: "audio/webm",
    dotNetRef: null,
    clips: new Map(),
    cleanups: [],
    lastLevelSent: 0
};

function pickMimeType() {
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

export async function startVoiceRecording(dotNetRef) {
    state.dotNetRef = dotNetRef;

    if (!navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === "undefined") {
        return {
            started: false,
            error: "المتصفح لا يدعم التسجيل الصوتي أو لا يعمل ضمن اتصال آمن."
        };
    }

    await stopVoiceRecording(false);

    let stream;
    try {
        stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    } catch (err) {
        const denied = err && (err.name === "NotAllowedError" || err.name === "PermissionDeniedError");
        return {
            started: false,
            error: denied
                ? "تم رفض إذن الميكروفون. اسمح بالوصول من إعدادات المتصفح."
                : "تعذر الوصول إلى الميكروفون."
        };
    }

    state.mediaStream = stream;
    state.chunks = [];
    state.shouldSave = false;
    state.startedAt = Date.now();

    const preferredMime = pickMimeType();
    const recorder = new MediaRecorder(stream, preferredMime ? { mimeType: preferredMime } : undefined);
    state.mimeType = recorder.mimeType || preferredMime || "audio/webm";
    state.mediaRecorder = recorder;

    recorder.ondataavailable = (event) => {
        if (event.data && event.data.size > 0) state.chunks.push(event.data);
    };

    recorder.onstop = () => {
        const shouldSave = state.shouldSave;
        const durationSeconds = Math.max(1, Math.round((Date.now() - state.startedAt) / 1000));
        const mimeType = state.mimeType || "audio/webm";
        const recordedChunks = state.chunks.slice();

        releaseRecordingResources();

        if (shouldSave && recordedChunks.length > 0 && state.dotNetRef) {
            const blob = new Blob(recordedChunks, { type: mimeType });
            const clipId = `voice-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
            const objectUrl = URL.createObjectURL(blob);
            state.clips.set(clipId, objectUrl);

            state.dotNetRef.invokeMethodAsync(
                "OnVoiceRecordingCompleted",
                clipId,
                objectUrl,
                durationSeconds,
                mimeType
            ).catch(() => {});
        }
    };

    recorder.start(250);

    state.timerInterval = setInterval(() => {
        const elapsed = Math.floor((Date.now() - state.startedAt) / 1000);
        if (state.dotNetRef) {
            state.dotNetRef.invokeMethodAsync("OnVoiceRecordingTick", elapsed).catch(() => {});
        }
        if (elapsed >= 180) stopVoiceRecording(true);
    }, 500);

    try {
        const AudioCtx = window.AudioContext || window.webkitAudioContext;
        if (AudioCtx) {
            const audioContext = new AudioCtx();
            const source = audioContext.createMediaStreamSource(stream);
            const analyser = audioContext.createAnalyser();
            analyser.fftSize = 128;
            source.connect(analyser);
            state.audioContext = audioContext;
            state.analyser = analyser;

            const dataArray = new Uint8Array(analyser.frequencyBinCount);
            const pollLevel = () => {
                if (!state.analyser) return;
                state.analyser.getByteFrequencyData(dataArray);
                let sum = 0;
                for (let i = 0; i < dataArray.length; i++) sum += dataArray[i];
                const level = Math.min(100, Math.round(((sum / dataArray.length) / 120) * 100));
                const now = performance.now();
                if (now - state.lastLevelSent >= 120 && state.dotNetRef) {
                    state.lastLevelSent = now;
                    state.dotNetRef.invokeMethodAsync("OnVoiceAudioLevel", level).catch(() => {});
                }
                state.levelRaf = requestAnimationFrame(pollLevel);
            };
            state.levelRaf = requestAnimationFrame(pollLevel);
        }
    } catch { }

    let speechStarted = false;
    try {
        const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
        if (SpeechRec) {
            const recognition = new SpeechRec();
            recognition.lang = "ar-SA";
            recognition.continuous = true;
            recognition.interimResults = true;
            recognition.onresult = (event) => {
                let finalSegment = "";
                let interimSegment = "";
                for (let i = event.resultIndex; i < event.results.length; i++) {
                    const transcript = event.results[i][0]?.transcript || "";
                    if (event.results[i].isFinal) finalSegment += transcript + " ";
                    else interimSegment += transcript;
                }
                if (state.dotNetRef && (finalSegment || interimSegment)) {
                    state.dotNetRef.invokeMethodAsync("OnVoiceTranscript", finalSegment.trim(), interimSegment.trim()).catch(() => {});
                }
            };
            recognition.onerror = () => {};
            recognition.start();
            state.recognition = recognition;
            speechStarted = true;
        }
    } catch { speechStarted = false; }

    return { started: true, transcribing: speechStarted, error: "" };
}

export async function stopVoiceRecording(save) {
    state.shouldSave = !!save;
    if (state.recognition) {
        try {
            state.recognition.onresult = null;
            state.recognition.stop();
        } catch { }
        state.recognition = null;
    }
    if (state.mediaRecorder && state.mediaRecorder.state !== "inactive") {
        try {
            state.mediaRecorder.stop();
            return;
        } catch { }
    }
    releaseRecordingResources();
}

export function revokeClip(clipId) {
    if (!clipId) return;
    const url = state.clips.get(clipId);
    if (url) {
        URL.revokeObjectURL(url);
        state.clips.delete(clipId);
    }
}

function releaseRecordingResources() {
    if (state.timerInterval) { clearInterval(state.timerInterval); state.timerInterval = null; }
    if (state.levelRaf) { cancelAnimationFrame(state.levelRaf); state.levelRaf = null; }
    if (state.audioContext) { try { state.audioContext.close(); } catch { } state.audioContext = null; state.analyser = null; }
    if (state.mediaStream) { state.mediaStream.getTracks().forEach((t) => { try { t.stop(); } catch { } }); state.mediaStream = null; }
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
    for (const url of state.clips.values()) { try { URL.revokeObjectURL(url); } catch { } }
    state.clips.clear();
    state.dotNetRef = null;
}
