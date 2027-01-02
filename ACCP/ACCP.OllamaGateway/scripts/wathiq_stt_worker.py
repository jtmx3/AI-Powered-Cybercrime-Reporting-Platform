"""
Persistent local Arabic Speech-to-Text worker for ACCP.OllamaGateway.
100% local, zero external API calls, CPU int8 (0 MB GPU VRAM contention with Ollama).
Decodes WAV natively and MP3/M4A/OGG/WEBM via ffmpeg into 16kHz mono float32 numpy arrays,
completely avoiding PyAV metadata_errors version issues.
Reads JSON-lines requests on stdin: {"path": "...", "language": "ar"}
Writes JSON-lines responses on stdout: {"ok": true, "transcript": "...", "language": "ar"}
Never prints audio content or transcripts to stderr.
"""
import json
import os
import shutil
import subprocess
import sys
import time
import wave

import numpy as np

os.environ.setdefault("HF_HUB_DISABLE_SYMLINKS_WARNING", "1")
os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")


def emit(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def find_ffmpeg() -> str | None:
    env_ff = os.environ.get("ACCP_FFMPEG_PATH", "").strip()
    if env_ff and os.path.isfile(env_ff):
        return env_ff
    found = shutil.which("ffmpeg")
    if found:
        return found
    # Common WinGet location on Windows when PATH wasn't refreshed inside a service/daemon.
    local_app = os.environ.get("LOCALAPPDATA", "")
    if local_app:
        winget_root = os.path.join(local_app, "Microsoft", "WinGet", "Packages")
        if os.path.isdir(winget_root):
            for root, _dirs, files in os.walk(winget_root):
                if "ffmpeg.exe" in files:
                    return os.path.join(root, "ffmpeg.exe")
    return None


def decode_audio_to_float32_16k(audio_path: str, ffmpeg_exe: str | None) -> np.ndarray:
    ext = os.path.splitext(audio_path)[1].lower()

    # Fast native path for standard 16kHz mono 16-bit PCM WAV (exact output of Wathiq browser recorder).
    if ext == ".wav":
        try:
            with wave.open(audio_path, "rb") as wf:
                if wf.getnchannels() == 1 and wf.getsampwidth() == 2 and wf.getframerate() == 16000:
                    raw = wf.readframes(wf.getnframes())
                    if len(raw) > 0:
                        return np.frombuffer(raw, dtype=np.int16).astype(np.float32) / 32768.0
        except Exception:
            pass

    if not ffmpeg_exe:
        raise RuntimeError("ffmpeg_not_found")

    last_exc: Exception | None = None
    for attempt in range(2):
        try:
            proc = subprocess.run(
                [
                    ffmpeg_exe,
                    "-nostdin",
                    "-hide_banner",
                    "-loglevel",
                    "error",
                    "-err_detect",
                    "ignore_err",
                    "-i",
                    audio_path,
                    "-ar",
                    "16000",
                    "-ac",
                    "1",
                    "-f",
                    "s16le",
                    "-acodec",
                    "pcm_s16le",
                    "pipe:1",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                check=True,
                timeout=25,
            )
            if not proc.stdout:
                return np.zeros((0,), dtype=np.float32)
            return np.frombuffer(proc.stdout, dtype=np.int16).astype(np.float32) / 32768.0
        except Exception as exc:
            last_exc = exc
            if attempt == 0:
                time.sleep(0.2)
    raise last_exc if last_exc is not None else RuntimeError("ffmpeg_decode_failed")


def main() -> int:
    model_name = os.environ.get("ACCP_STT_MODEL", "small").strip() or "small"
    device = os.environ.get("ACCP_STT_DEVICE", "cpu").strip() or "cpu"
    compute_type = os.environ.get("ACCP_STT_COMPUTE_TYPE", "int8").strip() or "int8"
    ffmpeg_exe = find_ffmpeg()

    try:
        from faster_whisper import WhisperModel
        model = WhisperModel(model_name, device=device, compute_type=compute_type)
    except Exception as exc:
        emit({"ready": False, "error": type(exc).__name__})
        return 1

    emit({
        "ready": True,
        "model": model_name,
        "device": device,
        "compute_type": compute_type,
        "ffmpeg": bool(ffmpeg_exe),
    })

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            audio_path = req.get("path", "")
            language = req.get("language", "ar") or "ar"
            if not audio_path or not os.path.isfile(audio_path):
                emit({"ok": False, "error": "missing_audio_file"})
                continue

            audio = decode_audio_to_float32_16k(audio_path, ffmpeg_exe)
            if audio.size < 1600:  # < 0.1s
                emit({"ok": True, "transcript": "", "language": language})
                continue

            domain_prompt = (
                "بلاغ جريمة إلكترونية في الأردن: واتساب، فيسبوك، إنستغرام، تيك توك، "
                "كليك، دينار، ابتزاز، احتيال، انتحال شخصية، مسودة بلاغ رسمي."
            )
            segments, info = model.transcribe(
                audio,
                language=language,
                beam_size=2,
                vad_filter=True,
                condition_on_previous_text=False,
                initial_prompt=domain_prompt,
            )
            parts = []
            total_chars = 0
            for seg in segments:
                text = (seg.text or "").strip()
                if not text:
                    continue
                parts.append(text)
                total_chars += len(text) + 1
                if total_chars >= 2000:
                    break

            transcript = " ".join(parts).strip()
            if len(transcript) > 2000:
                transcript = transcript[:2000].strip()

            emit({
                "ok": True,
                "transcript": transcript,
                "language": getattr(info, "language", language) or language,
            })
        except Exception as exc:
            emit({"ok": False, "error": type(exc).__name__})

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
