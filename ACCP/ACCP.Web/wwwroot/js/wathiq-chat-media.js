// WATHIQ — Chatbot Media Helpers (Direct PCM WAV Voice Recorder + File Upload Previews)

const state = {
    isRecording: false,
    mediaStream: null,
    audioContext: null,
    sourceNode: null,
    processorNode: null,
    zeroGainNode: null,
    pcmChunks: [],
    totalSamples: 0,
    peakAmplitude: 0,
    inputSampleRate: 48000,
    timerInterval: null,
    startedAt: 0,
    dotNetRef: null,
    clips: new Map(),
    cleanups: [],
    lastLevelSent: 0
};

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

function mergePcmChunks(chunks, totalSamples) {
    const merged = new Float32Array(totalSamples);
    let offset = 0;
    for (const chunk of chunks) {
        merged.set(chunk, offset);
        offset += chunk.length;
    }
    return merged;
}

function downsampleBuffer(samples, inputRate, targetRate) {
    if (!samples || samples.length === 0) return new Float32Array(0);
    if (inputRate <= targetRate) return samples;

    const ratio = inputRate / targetRate;
    const outLength = Math.max(1, Math.round(samples.length / ratio));
    const result = new Float32Array(outLength);

    let outIndex = 0;
    let inIndex = 0;
    while (outIndex < outLength) {
        const nextIn = Math.min(samples.length, Math.round((outIndex + 1) * ratio));
        let sum = 0;
        let count = 0;
        for (let i = inIndex; i < nextIn; i++) {
            sum += samples[i];
            count++;
        }
        result[outIndex] = count > 0 ? sum / count : 0;
        outIndex++;
        inIndex = nextIn;
    }
    return result;
}

function encodeWavPcm16(samples, sampleRate) {
    const dataLength = samples.length * 2;
    const buffer = new ArrayBuffer(44 + dataLength);
    const view = new DataView(buffer);

    const writeString = (offset, str) => {
        for (let i = 0; i < str.length; i++) {
            view.setUint8(offset + i, str.charCodeAt(i));
        }
    };

    writeString(0, "RIFF");
    view.setUint32(4, 36 + dataLength, true);
    writeString(8, "WAVE");
    writeString(12, "fmt ");
    view.setUint32(16, 16, true);
    view.setUint16(20, 1, true);
    view.setUint16(22, 1, true);
    view.setUint32(24, sampleRate, true);
    view.setUint32(28, sampleRate * 2, true);
    view.setUint16(32, 2, true);
    view.setUint16(34, 16, true);
    writeString(36, "data");
    view.setUint32(40, dataLength, true);

    let offset = 44;
    for (let i = 0; i < samples.length; i++) {
        const clamped = Math.max(-1, Math.min(1, samples[i]));
        view.setInt16(offset, clamped < 0 ? clamped * 0x8000 : clamped * 0x7FFF, true);
        offset += 2;
    }

    return new Blob([view], { type: "audio/wav" });
}

export async function startVoiceRecording(dotNetRef) {
    state.dotNetRef = dotNetRef;

    const AudioCtx = typeof window !== "undefined"
        ? (window.AudioContext || window.webkitAudioContext)
        : null;

    if (!navigator.mediaDevices?.getUserMedia || !AudioCtx) {
        return {
            started: false,
            error: "المتصفح لا يدعم التسجيل الصوتي أو لا يعمل ضمن اتصال آمن."
        };
    }

    // Release any previous recording cleanly first.
    await stopVoiceRecording(false);

    let stream;
    try {
        stream = await navigator.mediaDevices.getUserMedia({
            audio: {
                echoCancellation: true,
                noiseSuppression: true,
                autoGainControl: true
            }
        });
    } catch (err) {
        const denied = err && (err.name === "NotAllowedError" || err.name === "PermissionDeniedError");
        return {
            started: false,
            error: denied
                ? "تم رفض إذن الميكروفون. اسمح بالوصول من إعدادات المتصفح."
                : "تعذر الوصول إلى الميكروفون. تأكد من توصيله وعدم استخدامه في تطبيق آخر."
        };
    }

    try {
        const audioContext = new AudioCtx();
        if (audioContext.state === "suspended") {
            await audioContext.resume();
        }

        const sourceNode = audioContext.createMediaStreamSource(stream);
        const channelCount = Math.max(1, Math.min(2, sourceNode.channelCount || 1));
        const processorNode = audioContext.createScriptProcessor(4096, channelCount, 1);
        const zeroGainNode = audioContext.createGain();
        zeroGainNode.gain.value = 0;

        state.mediaStream = stream;
        state.audioContext = audioContext;
        state.sourceNode = sourceNode;
        state.processorNode = processorNode;
        state.zeroGainNode = zeroGainNode;
        state.inputSampleRate = audioContext.sampleRate || 48000;
        state.pcmChunks = [];
        state.totalSamples = 0;
        state.peakAmplitude = 0;
        state.startedAt = Date.now();
        state.isRecording = true;

        processorNode.onaudioprocess = (event) => {
            if (!state.isRecording) return;

            const input = event.inputBuffer;
            const ch0 = input.getChannelData(0);
            const ch1 = input.numberOfChannels > 1 ? input.getChannelData(1) : null;
            const frame = new Float32Array(ch0.length);

            if (ch1) {
                let p0 = 0;
                let p1 = 0;
                for (let i = 0; i < ch0.length; i++) {
                    const a0 = Math.abs(ch0[i]);
                    const a1 = Math.abs(ch1[i]);
                    if (a0 > p0) p0 = a0;
                    if (a1 > p1) p1 = a1;
                }
                if (p1 > 0.001 && p0 < 0.0002) {
                    frame.set(ch1);
                } else if (p0 > 0.001 && p1 < 0.0002) {
                    frame.set(ch0);
                } else {
                    for (let i = 0; i < ch0.length; i++) {
                        frame[i] = (ch0[i] + ch1[i]) * 0.5;
                    }
                }
            } else {
                frame.set(ch0);
            }

            let sumSq = 0;
            for (let i = 0; i < frame.length; i++) {
                const v = frame[i];
                const abs = Math.abs(v);
                if (abs > state.peakAmplitude) state.peakAmplitude = abs;
                sumSq += v * v;
            }

            state.pcmChunks.push(frame);
            state.totalSamples += frame.length;

            const now = performance.now();
            if (now - state.lastLevelSent >= 110 && state.dotNetRef) {
                state.lastLevelSent = now;
                const rms = Math.sqrt(sumSq / frame.length);
                const level = Math.min(100, Math.round(rms * 380));
                state.dotNetRef.invokeMethodAsync("OnVoiceAudioLevel", level).catch(() => {});
            }
        };

        // Connect through 0-gain sink so Chromium actively pumps audio frames without speaker echo.
        sourceNode.connect(processorNode);
        processorNode.connect(zeroGainNode);
        zeroGainNode.connect(audioContext.destination);

        state.timerInterval = setInterval(() => {
            if (!state.isRecording) return;
            const elapsed = Math.floor((Date.now() - state.startedAt) / 1000);
            if (state.dotNetRef) {
                state.dotNetRef.invokeMethodAsync("OnVoiceRecordingTick", elapsed).catch(() => {});
            }
            if (elapsed >= 180) {
                stopVoiceRecording(true);
            }
        }, 500);

        return { started: true, error: "" };
    } catch {
        releaseRecordingResources();
        return {
            started: false,
            error: "تعذر تهيئة مسجّل الصوت في المتصفح."
        };
    }
}

export async function stopVoiceRecording(save) {
    if (!state.isRecording) {
        releaseRecordingResources();
        return;
    }

    state.isRecording = false;

    const chunks = state.pcmChunks.slice();
    const totalSamples = state.totalSamples;
    const inputRate = state.inputSampleRate || 48000;
    const peak = state.peakAmplitude;
    const elapsedSeconds = Math.max(1, Math.round((Date.now() - state.startedAt) / 1000));
    const dotNetRef = state.dotNetRef;

    releaseRecordingResources();

    if (!save || totalSamples === 0 || !dotNetRef) {
        return;
    }

    const merged = mergePcmChunks(chunks, totalSamples);
    const targetRate = inputRate > 16000 ? 16000 : inputRate;
    const downsampled = downsampleBuffer(merged, inputRate, targetRate);
    const wavBlob = encodeWavPcm16(downsampled, targetRate);

    const clipId = `voice-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    const objectUrl = URL.createObjectURL(wavBlob);
    state.clips.set(clipId, objectUrl);

    const durationSeconds = Math.max(1, Math.round(downsampled.length / targetRate) || elapsedSeconds);
    const isSilent = peak < 0.0015;

    dotNetRef.invokeMethodAsync(
        "OnVoiceRecordingCompleted",
        clipId,
        objectUrl,
        durationSeconds,
        "audio/wav",
        isSilent
    ).catch(() => {});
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
    state.isRecording = false;
    if (state.timerInterval) {
        clearInterval(state.timerInterval);
        state.timerInterval = null;
    }
    if (state.processorNode) {
        try {
            state.processorNode.onaudioprocess = null;
            state.processorNode.disconnect();
        } catch { }
        state.processorNode = null;
    }
    if (state.sourceNode) {
        try { state.sourceNode.disconnect(); } catch { }
        state.sourceNode = null;
    }
    if (state.zeroGainNode) {
        try { state.zeroGainNode.disconnect(); } catch { }
        state.zeroGainNode = null;
    }
    if (state.audioContext) {
        try { state.audioContext.close(); } catch { }
        state.audioContext = null;
    }
    if (state.mediaStream) {
        state.mediaStream.getTracks().forEach((t) => {
            try { t.stop(); } catch { }
        });
        state.mediaStream = null;
    }
    state.pcmChunks = [];
    state.totalSamples = 0;
    state.peakAmplitude = 0;
}

function cleanupDomListeners() {
    while (state.cleanups.length > 0) {
        try { state.cleanups.pop()(); } catch { }
    }
}

export function disposeChatHelpers() {
    releaseRecordingResources();
    cleanupDomListeners();
    for (const url of state.clips.values()) {
        try { URL.revokeObjectURL(url); } catch { }
    }
    state.clips.clear();
    state.dotNetRef = null;
}
