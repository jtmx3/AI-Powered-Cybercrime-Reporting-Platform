using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ACCP.OllamaGateway;

/// <summary>
/// Persistent local Arabic Speech-to-Text engine backed by faster-whisper (CPU int8, 0 MB GPU VRAM).
/// Runs 100% locally on the gateway host; never sends audio to any third-party cloud API,
/// never logs audio or transcripts, and overwrites/deletes temporary audio files immediately.
/// </summary>
public sealed class LocalWhisperAudioTranscriber : IDisposable
{
    private const int WorkerStartupTimeoutSeconds = 90;
    private const int TranscriptionTimeoutSeconds = 40;

    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly string _pythonExecutable;
    private readonly string _workerScriptPath;
    private readonly bool _enabled;

    private Process? _process;
    private StreamWriter? _stdin;
    private StreamReader? _stdout;
    private volatile bool _isAvailable;
    private bool _disposed;

    public LocalWhisperAudioTranscriber(string contentRootPath)
    {
        var disabledEnv = Environment.GetEnvironmentVariable("ACCP_STT_DISABLED");
        _enabled = !string.Equals(disabledEnv, "true", StringComparison.OrdinalIgnoreCase);

        _pythonExecutable = Environment.GetEnvironmentVariable("ACCP_STT_PYTHON") ?? "python";
        _workerScriptPath = ResolveWorkerScriptPath(contentRootPath);

        if (_enabled && File.Exists(_workerScriptPath))
        {
            _ = Task.Run(WarmupAsync);
        }
    }

    public bool IsAvailable => _enabled && _isAvailable && _process is { HasExited: false };

    public async Task<string?> TranscribeAsync(
        byte[] audioBytes,
        string extension,
        CancellationToken cancellationToken = default)
    {
        if (!_enabled || audioBytes.Length == 0 || !File.Exists(_workerScriptPath))
            return null;

        var safeExt = extension.ToLowerInvariant() switch
        {
            ".wav" or ".mp3" or ".ogg" or ".oga" or ".webm" or ".m4a" => extension.ToLowerInvariant(),
            _ => throw new InvalidDataException("Unsupported audio extension.")
        };

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        string? tempPath = null;
        try
        {
            if (!await EnsureWorkerStartedLockedAsync(cancellationToken).ConfigureAwait(false))
                return null;

            var tempDir = Path.Combine(Path.GetTempPath(), "wathiq-stt-ephemeral");
            Directory.CreateDirectory(tempDir);
            tempPath = Path.Combine(tempDir, $"{Guid.NewGuid():N}{safeExt}");
            await File.WriteAllBytesAsync(tempPath, audioBytes, cancellationToken).ConfigureAwait(false);

            for (var attempt = 0; attempt < 2; attempt++)
            {
                if (!await EnsureWorkerStartedLockedAsync(cancellationToken).ConfigureAwait(false))
                    return null;

                var requestJson = JsonSerializer.Serialize(new { path = tempPath, language = "ar" });
                await _stdin!.WriteLineAsync(requestJson.AsMemory(), cancellationToken).ConfigureAwait(false);
                await _stdin.FlushAsync(cancellationToken).ConfigureAwait(false);

                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeoutCts.CancelAfter(TimeSpan.FromSeconds(TranscriptionTimeoutSeconds));

                var responseLine = await _stdout!.ReadLineAsync(timeoutCts.Token).ConfigureAwait(false);
                if (string.IsNullOrWhiteSpace(responseLine))
                {
                    ResetWorkerLocked();
                    if (attempt == 0)
                    {
                        await Task.Delay(150, cancellationToken).ConfigureAwait(false);
                        continue;
                    }
                    return null;
                }

                using var doc = JsonDocument.Parse(responseLine);
                if (!doc.RootElement.TryGetProperty("ok", out var okEl) || okEl.ValueKind != JsonValueKind.True)
                {
                    if (attempt == 0)
                    {
                        await Task.Delay(150, cancellationToken).ConfigureAwait(false);
                        continue;
                    }
                    return null;
                }

                if (!doc.RootElement.TryGetProperty("transcript", out var transcriptEl) ||
                    transcriptEl.ValueKind != JsonValueKind.String)
                    return string.Empty;

                return (transcriptEl.GetString() ?? string.Empty).Trim();
            }

            return null;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            ResetWorkerLocked();
            throw;
        }
        catch (Exception)
        {
            ResetWorkerLocked();
            return null;
        }
        finally
        {
            SecureDeleteTempFile(tempPath);
            _gate.Release();
        }
    }

    private async Task WarmupAsync()
    {
        try
        {
            await _gate.WaitAsync().ConfigureAwait(false);
            try
            {
                await EnsureWorkerStartedLockedAsync(CancellationToken.None).ConfigureAwait(false);
            }
            finally
            {
                _gate.Release();
            }
        }
        catch
        {
            _isAvailable = false;
        }
    }

    private async Task<bool> EnsureWorkerStartedLockedAsync(CancellationToken ct)
    {
        if (_disposed || !_enabled || !File.Exists(_workerScriptPath))
            return false;

        if (_process is { HasExited: false } && _stdin is not null && _stdout is not null && _isAvailable)
            return true;

        ResetWorkerLocked();

        var startInfo = new ProcessStartInfo
        {
            FileName = _pythonExecutable,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        startInfo.ArgumentList.Add("-X");
        startInfo.ArgumentList.Add("utf8");
        startInfo.ArgumentList.Add("-u");
        startInfo.ArgumentList.Add(_workerScriptPath);

        var proc = new Process { StartInfo = startInfo };
        if (!proc.Start())
        {
            proc.Dispose();
            return false;
        }

        // Drain stderr asynchronously so Python warnings can never deadlock the pipe.
        _ = Task.Run(async () =>
        {
            try
            {
                while (await proc.StandardError.ReadLineAsync().ConfigureAwait(false) is not null)
                {
                }
            }
            catch
            {
            }
        });

        using var startupCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        startupCts.CancelAfter(TimeSpan.FromSeconds(WorkerStartupTimeoutSeconds));

        string? readyLine;
        try
        {
            readyLine = await proc.StandardOutput.ReadLineAsync(startupCts.Token).ConfigureAwait(false);
        }
        catch
        {
            TryKill(proc);
            proc.Dispose();
            return false;
        }

        if (string.IsNullOrWhiteSpace(readyLine))
        {
            TryKill(proc);
            proc.Dispose();
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(readyLine);
            if (!doc.RootElement.TryGetProperty("ready", out var readyEl) ||
                readyEl.ValueKind != JsonValueKind.True)
            {
                TryKill(proc);
                proc.Dispose();
                return false;
            }
        }
        catch
        {
            TryKill(proc);
            proc.Dispose();
            return false;
        }

        _process = proc;
        _stdin = proc.StandardInput;
        _stdout = proc.StandardOutput;
        _isAvailable = true;
        return true;
    }

    private void ResetWorkerLocked()
    {
        _isAvailable = false;
        try { _stdin?.Dispose(); } catch { }
        try { _stdout?.Dispose(); } catch { }
        if (_process is not null)
        {
            TryKill(_process);
            try { _process.Dispose(); } catch { }
        }
        _stdin = null;
        _stdout = null;
        _process = null;
    }

    private static void TryKill(Process process)
    {
        try
        {
            if (!process.HasExited)
                process.Kill(entireProcessTree: true);
        }
        catch
        {
        }
    }

    private static void SecureDeleteTempFile(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            return;

        try
        {
            var info = new FileInfo(path);
            if (info.Length is > 0 and <= 10 * 1024 * 1024)
            {
                var zeros = new byte[Math.Min((int)info.Length, 64 * 1024)];
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None);
                long remaining = info.Length;
                while (remaining > 0)
                {
                    var chunk = (int)Math.Min(remaining, zeros.Length);
                    fs.Write(zeros, 0, chunk);
                    remaining -= chunk;
                }
                fs.Flush();
            }
        }
        catch
        {
        }
        finally
        {
            try { File.Delete(path); } catch { }
        }
    }

    private static string ResolveWorkerScriptPath(string contentRootPath)
    {
        var envPath = Environment.GetEnvironmentVariable("ACCP_STT_WORKER_SCRIPT");
        if (!string.IsNullOrWhiteSpace(envPath) && File.Exists(envPath))
            return envPath;

        var candidates = new[]
        {
            Path.Combine(contentRootPath, "scripts", "wathiq_stt_worker.py"),
            Path.Combine(AppContext.BaseDirectory, "scripts", "wathiq_stt_worker.py"),
            Path.Combine(contentRootPath, "ACCP", "ACCP.OllamaGateway", "scripts", "wathiq_stt_worker.py")
        };

        return candidates.FirstOrDefault(File.Exists) ?? candidates[0];
    }

    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;
        ResetWorkerLocked();
        _gate.Dispose();
    }
}
