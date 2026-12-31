using System.Security.Cryptography;
using ACCP.Application.Chat;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.ML.OnnxRuntime;
using Microsoft.ML.OnnxRuntime.Tensors;
using SkiaSharp;

namespace ACCP.Infrastructure.Security;

public sealed class OnnxSensitiveMediaOptions
{
    public const string SectionName = "AI:SensitiveMedia";
    public const string ModelPathEnvVar = "ACCP_SENSITIVE_MEDIA_ONNX_MODEL_PATH";
    public const string ModelSha256EnvVar = "ACCP_SENSITIVE_MEDIA_ONNX_MODEL_SHA256";

    public string ModelPath { get; set; } = string.Empty;

    public string? ContentRootPath { get; set; }

    /// <summary>
    /// Optional additional allowlisted directory root for ONNX model resolution.
    /// </summary>
    public string? TrustedModelRoot { get; set; }

    /// <summary>
    /// Optional expected lowercase/uppercase 64-hex SHA-256 digest of the ONNX model file.
    /// When configured, model loading fails closed if the computed digest does not match.
    /// </summary>
    public string ExpectedSha256 { get; set; } = string.Empty;

    /// <summary>
    /// When true, model loading fails closed unless ExpectedSha256 (or env var) is configured
    /// and matches the model file on disk (NEW-M-09).
    /// </summary>
    public bool RequireSha256 { get; set; }

    /// <summary>
    /// Probability threshold at or above which an image is classified as Sensitive.
    /// </summary>
    public float SensitiveThreshold { get; set; } = 0.60f;

    /// <summary>
    /// Probability threshold at or above which an image is classified as Uncertain (fail-closed).
    /// </summary>
    public float UncertainThreshold { get; set; } = 0.30f;

    /// <summary>
    /// Stricter precautionary uncertain threshold used when the conversation involves a minor
    /// or explicit intimate/AI-edited photo extortion context.
    /// </summary>
    public float MinorOrIntimateUncertainThreshold { get; set; } = 0.20f;

    public int IntraOpNumThreads { get; set; } = 2;

    /// <summary>
    /// Maximum concurrent ONNX inference + bitmap preprocessing operations permitted in-process.
    /// </summary>
    public int MaxConcurrentInferences { get; set; } = 2;

    /// <summary>
    /// Maximum time (in seconds) a caller waits for a concurrency slot before failing closed.
    /// </summary>
    public int InferenceTimeoutSeconds { get; set; } = 15;

    public static string ResolveDefaultModelPath() =>
        ResolveEffectiveModelPath(configuredPath: null, contentRootPath: null, trustedModelRoot: null);

    public static string ResolveEffectiveModelPath(string? configuredPath, string? contentRootPath) =>
        ResolveEffectiveModelPath(configuredPath, contentRootPath, trustedModelRoot: null);

    public static string ResolveEffectiveModelPath(
        string? configuredPath,
        string? contentRootPath,
        string? trustedModelRoot)
    {
        var baseDir = !string.IsNullOrWhiteSpace(contentRootPath)
            ? Path.GetFullPath(contentRootPath.Trim())
            : Path.GetFullPath(AppContext.BaseDirectory);

        var allowedRoots = BuildAllowedModelRoots(baseDir, trustedModelRoot);

        // 1. Explicit configuration (AI:SensitiveMedia:ModelPath / AI__SensitiveMedia__ModelPath)
        if (!string.IsNullOrWhiteSpace(configuredPath))
        {
            return ResolveAndValidateExplicitPath(configuredPath.Trim(), baseDir, allowedRoots);
        }

        // 2. Explicit environment variable (ACCP_SENSITIVE_MEDIA_ONNX_MODEL_PATH)
        var env = Environment.GetEnvironmentVariable(ModelPathEnvVar);
        if (!string.IsNullOrWhiteSpace(env))
        {
            return ResolveAndValidateExplicitPath(env.Trim(), baseDir, allowedRoots);
        }

        // 3. Hosted App_Data path (outside wwwroot and outside Git, standard on IIS / MonsterASP)
        var appDataCandidate = Path.GetFullPath(
            Path.Combine(baseDir, "App_Data", "Models", "falconsai-nsfw-onnx", "model_quantized.onnx"));
        if (File.Exists(appDataCandidate))
            return ValidateResolvedModelPath(appDataCandidate, allowedRoots);

        // 4. Local developer workstation fallback
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrWhiteSpace(home))
        {
            var localCandidate = Path.GetFullPath(
                Path.Combine(home, "accp-local-models", "falconsai-nsfw-onnx", "model_quantized.onnx"));
            if (File.Exists(localCandidate))
                return ValidateResolvedModelPath(localCandidate, allowedRoots);
            return localCandidate;
        }

        return appDataCandidate;
    }

    private static List<string> BuildAllowedModelRoots(string baseDir, string? trustedModelRoot)
    {
        var roots = new List<string>(3)
        {
            Path.GetFullPath(Path.Combine(baseDir, "App_Data", "Models"))
        };

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrWhiteSpace(home))
        {
            roots.Add(Path.GetFullPath(Path.Combine(home, "accp-local-models")));
        }

        if (!string.IsNullOrWhiteSpace(trustedModelRoot))
        {
            var trimmedRoot = trustedModelRoot.Trim();
            roots.Add(Path.IsPathRooted(trimmedRoot)
                ? Path.GetFullPath(trimmedRoot)
                : Path.GetFullPath(Path.Combine(baseDir, trimmedRoot)));
        }

        return roots;
    }

    private static string ResolveAndValidateExplicitPath(
        string candidate,
        string baseDir,
        IReadOnlyList<string> allowedRoots)
    {
        if (candidate.Contains('\0') ||
            candidate.Split(['/', '\\']).Any(segment => segment == ".."))
        {
            throw new InvalidOperationException(
                "ONNX sensitive-media model path contains disallowed traversal segments.");
        }

        var fullPath = Path.IsPathRooted(candidate)
            ? Path.GetFullPath(candidate)
            : Path.GetFullPath(Path.Combine(baseDir, candidate));

        return ValidateResolvedModelPath(fullPath, allowedRoots);
    }

    private static string ValidateResolvedModelPath(string fullPath, IReadOnlyList<string> allowedRoots)
    {
        if (!fullPath.EndsWith(".onnx", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                "ONNX sensitive-media model path must target an .onnx file.");
        }

        if (!IsWithinAnyDirectory(fullPath, allowedRoots))
        {
            throw new InvalidOperationException(
                "ONNX sensitive-media model path is outside the allowlisted model directories.");
        }

        if (File.Exists(fullPath))
        {
            var linkTarget = File.ResolveLinkTarget(fullPath, returnFinalTarget: true);
            if (linkTarget is not null)
            {
                var resolvedTarget = Path.GetFullPath(linkTarget.FullName);
                if (!resolvedTarget.EndsWith(".onnx", StringComparison.OrdinalIgnoreCase) ||
                    !IsWithinAnyDirectory(resolvedTarget, allowedRoots))
                {
                    throw new InvalidOperationException(
                        "ONNX sensitive-media model symlink resolves outside the allowlisted model directories.");
                }
            }
        }

        return fullPath;
    }

    private static bool IsWithinAnyDirectory(string fullPath, IReadOnlyList<string> allowedRoots)
    {
        var comparison = OperatingSystem.IsWindows()
            ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal;

        foreach (var root in allowedRoots)
        {
            var normalizedRoot = root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                + Path.DirectorySeparatorChar;
            if (fullPath.StartsWith(normalizedRoot, comparison))
            {
                return true;
            }
        }

        return false;
    }
}

public readonly record struct NsfwClassificationScore(float NormalProbability, float NsfwProbability);

/// <summary>
/// Abstraction over the local ONNX neural classifier so unit tests can deterministically
/// verify Sensitive, Uncertain, Safe, and ClassifierError fail-closed behavior without
/// relying on explicit imagery.
/// </summary>
public interface ILocalNsfwImageClassifier
{
    bool IsAvailable { get; }
    NsfwClassificationScore Classify(ReadOnlySpan<byte> imageBytes);
}

/// <summary>
/// Local CPU ONNX Runtime classifier for Falconsai/nsfw_image_detection (Apache-2.0, ViT-Base 224x224).
///
/// Important scope boundary:
/// - This classifier estimates visual nudity / explicit sexual content probability ONLY.
/// - It does NOT detect whether an image is AI-generated, deepfaked, or authentic.
/// - It runs 100% locally in-process on CPU with zero external API calls.
/// </summary>
public sealed class FalconsaiOnnxNsfwClassifier : ILocalNsfwImageClassifier, IDisposable
{
    public const int MaxImageDimension = 4096;
    public const long MaxImagePixels = 16_777_216L;

    private const int ImageSize = 224;
    private const int ChannelSize = ImageSize * ImageSize;
    private readonly InferenceSession? _session;
    private readonly SemaphoreSlim _inferenceGate;
    private readonly TimeSpan _inferenceTimeout;
    private readonly string _inputName = "pixel_values";
    private readonly int _nsfwIndex = 1;
    private readonly int _normalIndex = 0;
    private readonly object _disposeSync = new();
    private int _activeInferences;
    private int _disposed;
    private bool _resourcesReleased;

    public bool IsAvailable => _session is not null && Volatile.Read(ref _disposed) == 0;

    public FalconsaiOnnxNsfwClassifier(
        IOptions<OnnxSensitiveMediaOptions> options,
        ILogger<FalconsaiOnnxNsfwClassifier> logger)
    {
        var cfg = options?.Value ?? new OnnxSensitiveMediaOptions();
        var maxConcurrent = Math.Clamp(cfg.MaxConcurrentInferences, 1, 8);
        _inferenceGate = new SemaphoreSlim(maxConcurrent, maxConcurrent);
        _inferenceTimeout = TimeSpan.FromSeconds(Math.Clamp(cfg.InferenceTimeoutSeconds, 1, 60));

        string effectiveModelPath;
        try
        {
            effectiveModelPath = OnnxSensitiveMediaOptions.ResolveEffectiveModelPath(
                cfg.ModelPath,
                cfg.ContentRootPath,
                cfg.TrustedModelRoot);
        }
        catch (Exception ex)
        {
            logger.LogWarning(
                "Local ONNX sensitive-media model path rejected; image uploads will fail closed. ErrorType: {ErrorType}.",
                ex.GetType().Name);
            return;
        }

        if (string.IsNullOrWhiteSpace(effectiveModelPath) || !File.Exists(effectiveModelPath))
        {
            logger.LogWarning("Local ONNX sensitive-media model file was not found; image uploads will fail closed while text chat stays available.");
            return;
        }

        var expectedSha256 = !string.IsNullOrWhiteSpace(cfg.ExpectedSha256)
            ? cfg.ExpectedSha256
            : Environment.GetEnvironmentVariable(OnnxSensitiveMediaOptions.ModelSha256EnvVar);

        if (cfg.RequireSha256 && string.IsNullOrWhiteSpace(expectedSha256))
        {
            logger.LogWarning(
                "Local ONNX sensitive-media model RequireSha256 is enabled, but no ExpectedSha256 is configured; refusing to load model fail-closed.");
            return;
        }

        if (!string.IsNullOrWhiteSpace(expectedSha256))
        {
            try
            {
                if (!VerifyModelSha256(effectiveModelPath, expectedSha256))
                {
                    logger.LogWarning(
                        "Local ONNX sensitive-media model SHA-256 verification failed; refusing to load model fail-closed.");
                    return;
                }
            }
            catch (Exception ex)
            {
                logger.LogWarning(
                    "Local ONNX sensitive-media model SHA-256 verification threw {ErrorType}; refusing to load model fail-closed.",
                    ex.GetType().Name);
                return;
            }
        }

        try
        {
            using var sessionOptions = new SessionOptions();
            sessionOptions.IntraOpNumThreads = Math.Clamp(cfg.IntraOpNumThreads, 1, 4);
            sessionOptions.InterOpNumThreads = 1;
            sessionOptions.GraphOptimizationLevel = GraphOptimizationLevel.ORT_ENABLE_ALL;

            _session = new InferenceSession(effectiveModelPath, sessionOptions);
            var firstInput = _session.InputMetadata.Keys.FirstOrDefault();
            if (!string.IsNullOrWhiteSpace(firstInput))
                _inputName = firstInput;
        }
        catch (Exception ex)
        {
            logger.LogWarning("Failed to initialize local ONNX sensitive-media classifier. ErrorType: {ErrorType}.", ex.GetType().Name);
            _session = null;
        }
    }

    public NsfwClassificationScore Classify(ReadOnlySpan<byte> imageBytes)
    {
        if (!TryBeginInference())
        {
            throw new ObjectDisposedException(nameof(FalconsaiOnnxNsfwClassifier));
        }

        var acquiredPermit = false;
        try
        {
            if (_session is null)
                throw new InvalidOperationException("Local ONNX NSFW classifier is not loaded.");

            // Fast fail-closed header check before consuming a concurrency slot or allocating pixel buffers.
            ValidateImageDimensions(imageBytes);

            if (!_inferenceGate.Wait(_inferenceTimeout))
                throw new TimeoutException("Local ONNX sensitive-media classifier concurrency limit reached.");

            acquiredPermit = true;

            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            var tensorData = PreprocessToViTTensor(imageBytes);
            try
            {
                var inputTensor = new DenseTensor<float>(tensorData, [1, 3, ImageSize, ImageSize]);
                var inputs = new List<NamedOnnxValue>(1)
                {
                    NamedOnnxValue.CreateFromTensor(_inputName, inputTensor)
                };

                using var results = _session.Run(inputs);
                var logits = results[0].AsEnumerable<float>().ToArray();
                if (logits.Length < 2)
                    throw new InvalidOperationException("Unexpected ONNX output tensor shape.");

                var maxLogit = MathF.Max(logits[_normalIndex], logits[_nsfwIndex]);
                var expNormal = MathF.Exp(logits[_normalIndex] - maxLogit);
                var expNsfw = MathF.Exp(logits[_nsfwIndex] - maxLogit);
                var sum = expNormal + expNsfw;
                if (sum <= 0f || float.IsNaN(sum) || float.IsInfinity(sum))
                    throw new InvalidOperationException("Non-finite ONNX classification output.");

                return new NsfwClassificationScore(expNormal / sum, expNsfw / sum);
            }
            finally
            {
                Array.Clear(tensorData);
            }
        }
        finally
        {
            if (acquiredPermit)
            {
                try
                {
                    _inferenceGate.Release();
                }
                catch (ObjectDisposedException)
                {
                    // Ignore if disposed during shutdown race.
                }
            }

            EndInference();
        }
    }

    private bool TryBeginInference()
    {
        lock (_disposeSync)
        {
            if (_disposed != 0)
            {
                return false;
            }

            _activeInferences++;
            return true;
        }
    }

    private void EndInference()
    {
        var shouldRelease = false;
        lock (_disposeSync)
        {
            _activeInferences--;
            if (_disposed != 0 && _activeInferences == 0 && !_resourcesReleased)
            {
                _resourcesReleased = true;
                shouldRelease = true;
            }
        }

        if (shouldRelease)
        {
            _session?.Dispose();
            _inferenceGate.Dispose();
        }
    }

    public static bool VerifyModelSha256(string modelPath, string expectedSha256)
    {
        if (string.IsNullOrWhiteSpace(modelPath) || !File.Exists(modelPath))
            return false;

        var normalized = (expectedSha256 ?? string.Empty).Trim();
        if (normalized.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
            normalized = normalized["sha256:".Length..].Trim();

        if (normalized.Length != 64)
            return false;

        byte[] expectedBytes;
        try
        {
            expectedBytes = Convert.FromHexString(normalized);
        }
        catch (FormatException)
        {
            return false;
        }

        using var stream = File.OpenRead(modelPath);
        var actualBytes = SHA256.HashData(stream);
        return CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes);
    }

    public static (int Width, int Height) ValidateImageDimensions(ReadOnlySpan<byte> imageBytes)
    {
        if (imageBytes.IsEmpty)
            throw new InvalidDataException("Image payload is empty.");

        using var skData = SKData.CreateCopy(imageBytes);
        using var codec = SKCodec.Create(skData)
            ?? throw new InvalidDataException("Unable to inspect image header for ONNX sensitive-media screening.");

        ValidateCodecDimensions(codec.Info);
        return (codec.Info.Width, codec.Info.Height);
    }

    public static float[] PreprocessToViTTensor(ReadOnlySpan<byte> imageBytes)
    {
        if (imageBytes.IsEmpty)
            throw new InvalidDataException("Image payload is empty.");

        // Inspect image header bounds via SKCodec BEFORE decoding pixel buffers to defeat image bombs.
        using var skData = SKData.CreateCopy(imageBytes);
        using var codec = SKCodec.Create(skData)
            ?? throw new InvalidDataException("Unable to inspect image header for ONNX sensitive-media screening.");

        ValidateCodecDimensions(codec.Info);

        // Decode PNG/JPEG/WEBP safely using MIT-licensed SkiaSharp after verifying dimensions.
        using var bitmap = SKBitmap.Decode(codec)
            ?? throw new InvalidDataException("Unable to decode image for ONNX sensitive-media screening.");

        var targetInfo = new SKImageInfo(ImageSize, ImageSize, SKColorType.Rgba8888, SKAlphaType.Opaque);
        using var resized = new SKBitmap(targetInfo);

        using (var canvas = new SKCanvas(resized))
        {
            canvas.Clear(SKColors.White);
            using var skImage = SKImage.FromBitmap(bitmap);
            var sampling = new SKSamplingOptions(SKFilterMode.Linear, SKMipmapMode.None);
            canvas.DrawImage(skImage, new SKRect(0, 0, ImageSize, ImageSize), sampling);
        }

        // Falconsai preprocessor_config.json: rescale 1/255, mean=[0.5, 0.5, 0.5], std=[0.5, 0.5, 0.5]
        // Equivalent to (channel / 255.0f - 0.5f) / 0.5f = (channel / 127.5f) - 1.0f
        var rgba = resized.GetPixelSpan();
        var tensor = new float[3 * ChannelSize];

        for (int i = 0; i < ChannelSize; i++)
        {
            int px = i * 4;
            tensor[i] = (rgba[px] / 127.5f) - 1.0f;                     // R
            tensor[ChannelSize + i] = (rgba[px + 1] / 127.5f) - 1.0f;   // G
            tensor[(2 * ChannelSize) + i] = (rgba[px + 2] / 127.5f) - 1.0f; // B
        }

        return tensor;
    }

    private static void ValidateCodecDimensions(SKImageInfo info)
    {
        if (info.Width <= 0 ||
            info.Height <= 0 ||
            info.Width > MaxImageDimension ||
            info.Height > MaxImageDimension ||
            ((long)info.Width * info.Height > MaxImagePixels))
        {
            throw new InvalidDataException(
                $"Image dimensions ({info.Width}x{info.Height}) exceed allowed bounds for ONNX sensitive-media screening.");
        }
    }

    public void Dispose()
    {
        var shouldReleaseNow = false;
        lock (_disposeSync)
        {
            if (_disposed != 0)
            {
                return;
            }

            Volatile.Write(ref _disposed, 1);
            if (_activeInferences == 0 && !_resourcesReleased)
            {
                _resourcesReleased = true;
                shouldReleaseNow = true;
            }
        }

        if (shouldReleaseNow)
        {
            _session?.Dispose();
            _inferenceGate.Dispose();
        }
    }
}

/// <summary>
/// Primary local sensitive-media gate combining:
/// 1. Local ONNX neural NSFW classifier (Falconsai/nsfw_image_detection, Apache-2.0) on CPU.
/// 2. Backup context/precautionary gate (<see cref="LocalIntakeSensitiveMediaGate"/>) for
///    explicitly self-disclosed sensitive files or minor/intimate precautionary holds.
/// 3. Strict fail-closed policy: Sensitive, Uncertain, missing model, decode failure, or any
///    classifier error withholds the image before persistence, thumbnailing, or LLM vision.
/// </summary>
public sealed class OnnxIntakeSensitiveMediaGate : IIntakeSensitiveMediaGate
{
    private readonly ILocalNsfwImageClassifier _classifier;
    private readonly LocalIntakeSensitiveMediaGate _backupGate;
    private readonly OnnxSensitiveMediaOptions _options;
    private readonly ILogger<OnnxIntakeSensitiveMediaGate> _logger;

    public OnnxIntakeSensitiveMediaGate(
        ILocalNsfwImageClassifier classifier,
        LocalIntakeSensitiveMediaGate backupGate,
        IOptions<OnnxSensitiveMediaOptions> options,
        ILogger<OnnxIntakeSensitiveMediaGate> logger)
    {
        _classifier = classifier;
        _backupGate = backupGate;
        _options = options?.Value ?? new OnnxSensitiveMediaOptions();
        _logger = logger;
    }

    public bool IsImageScreeningAvailable => _classifier.IsAvailable;

    public async Task<IntakeSensitiveMediaAssessment> EvaluateAsync(
        ReadOnlyMemory<byte> imageBytes,
        IntakeSensitiveMediaContext context,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (imageBytes.IsEmpty)
        {
            return new IntakeSensitiveMediaAssessment(
                SensitiveMediaDecision.Uncertain,
                IntakeSensitiveMediaConstants.EmptyPayloadReasonCode);
        }

        // 1. Fail-closed if the local ONNX neural classifier is unavailable
        if (!_classifier.IsAvailable)
        {
            _logger.LogWarning("Local ONNX sensitive-media classifier is unavailable; withholding upload fail-closed.");
            return new IntakeSensitiveMediaAssessment(
                SensitiveMediaDecision.Uncertain,
                IntakeSensitiveMediaConstants.ClassifierUnavailableReasonCode);
        }

        // 2. Run zero-allocation filename/caption self-disclosure hints FIRST (never decode PNG
        //    buffers ahead of ONNX for ordinary uploads — NEW-M-09).
        if (_backupGate.EvaluateExplicitTextHints(context) is { } explicitHintResult)
        {
            return explicitHintResult;
        }

        // 3. Run the local ONNX ViT NSFW classifier on CPU (zero external calls)
        NsfwClassificationScore score;
        try
        {
            score = _classifier.Classify(imageBytes.Span);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(
                "Local ONNX sensitive-media classification failed; withholding upload fail-closed. ErrorType: {ErrorType}.",
                ex.GetType().Name);
            return new IntakeSensitiveMediaAssessment(
                SensitiveMediaDecision.Uncertain,
                IntakeSensitiveMediaConstants.ClassifierErrorReasonCode);
        }

        var uncertainThreshold = (context.IsMinorConversation || context.HasIntimateOrAiPhotoContext)
            ? Math.Min(_options.UncertainThreshold, _options.MinorOrIntimateUncertainThreshold)
            : _options.UncertainThreshold;

        if (score.NsfwProbability >= _options.SensitiveThreshold)
        {
            return new IntakeSensitiveMediaAssessment(
                SensitiveMediaDecision.Sensitive,
                "onnx_nsfw_detected");
        }

        if (score.NsfwProbability >= uncertainThreshold)
        {
            return new IntakeSensitiveMediaAssessment(
                SensitiveMediaDecision.Uncertain,
                "onnx_nsfw_uncertain");
        }

        // 4. Backup heuristic pixel layer ONLY as a precautionary hold in minor or intimate/AI-photo
        //    conversations (avoids decoding up to 32 MiB PNGs for normal uploads outside the ONNX gate).
        if (context.IsMinorConversation || context.HasIntimateOrAiPhotoContext)
        {
            var backupResult = await _backupGate.EvaluateAsync(imageBytes, context, cancellationToken);
            if (backupResult.Decision == SensitiveMediaDecision.Sensitive)
            {
                return new IntakeSensitiveMediaAssessment(
                    SensitiveMediaDecision.Sensitive,
                    "backup_precautionary_" + backupResult.ReasonCode);
            }

            if (backupResult.Decision == SensitiveMediaDecision.Uncertain)
            {
                return new IntakeSensitiveMediaAssessment(
                    SensitiveMediaDecision.Uncertain,
                    "backup_precautionary_" + backupResult.ReasonCode);
            }
        }

        return new IntakeSensitiveMediaAssessment(
            SensitiveMediaDecision.SafeForTextAnalysis,
            "onnx_verified_safe");
    }
}
