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

    public string ModelPath { get; set; } = string.Empty;

    public string? ContentRootPath { get; set; }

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

    public static string ResolveDefaultModelPath() =>
        ResolveEffectiveModelPath(configuredPath: null, contentRootPath: null);

    public static string ResolveEffectiveModelPath(string? configuredPath, string? contentRootPath)
    {
        var baseDir = !string.IsNullOrWhiteSpace(contentRootPath)
            ? contentRootPath.Trim()
            : AppContext.BaseDirectory;

        // 1. Explicit configuration (AI:SensitiveMedia:ModelPath / AI__SensitiveMedia__ModelPath)
        if (!string.IsNullOrWhiteSpace(configuredPath))
        {
            var trimmed = configuredPath.Trim();
            return Path.IsPathRooted(trimmed)
                ? trimmed
                : Path.GetFullPath(Path.Combine(baseDir, trimmed));
        }

        // 2. Explicit environment variable (ACCP_SENSITIVE_MEDIA_ONNX_MODEL_PATH)
        var env = Environment.GetEnvironmentVariable("ACCP_SENSITIVE_MEDIA_ONNX_MODEL_PATH");
        if (!string.IsNullOrWhiteSpace(env))
        {
            var trimmedEnv = env.Trim();
            return Path.IsPathRooted(trimmedEnv)
                ? trimmedEnv
                : Path.GetFullPath(Path.Combine(baseDir, trimmedEnv));
        }

        // 3. Hosted App_Data path (outside wwwroot and outside Git, standard on IIS / MonsterASP)
        var appDataCandidate = Path.GetFullPath(
            Path.Combine(baseDir, "App_Data", "Models", "falconsai-nsfw-onnx", "model_quantized.onnx"));
        if (File.Exists(appDataCandidate))
            return appDataCandidate;

        // 4. Local developer workstation fallback
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrWhiteSpace(home))
        {
            var localCandidate = Path.Combine(home, "accp-local-models", "falconsai-nsfw-onnx", "model_quantized.onnx");
            if (File.Exists(localCandidate))
                return localCandidate;
            return localCandidate;
        }

        return appDataCandidate;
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
    private const int ImageSize = 224;
    private const int ChannelSize = ImageSize * ImageSize;
    private readonly InferenceSession? _session;
    private readonly string _inputName = "pixel_values";
    private readonly int _nsfwIndex = 1;
    private readonly int _normalIndex = 0;

    public bool IsAvailable => _session is not null;

    public FalconsaiOnnxNsfwClassifier(
        IOptions<OnnxSensitiveMediaOptions> options,
        ILogger<FalconsaiOnnxNsfwClassifier> logger)
    {
        var cfg = options?.Value ?? new OnnxSensitiveMediaOptions();
        var effectiveModelPath = OnnxSensitiveMediaOptions.ResolveEffectiveModelPath(cfg.ModelPath, cfg.ContentRootPath);
        if (string.IsNullOrWhiteSpace(effectiveModelPath) || !File.Exists(effectiveModelPath))
        {
            logger.LogWarning("Local ONNX sensitive-media model file was not found; image uploads will fail closed while text chat stays available.");
            return;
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
        if (_session is null)
            throw new InvalidOperationException("Local ONNX NSFW classifier is not loaded.");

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

    private static float[] PreprocessToViTTensor(ReadOnlySpan<byte> imageBytes)
    {
        // Decode PNG/JPEG/WEBP safely using MIT-licensed SkiaSharp
        using var bitmap = SKBitmap.Decode(imageBytes)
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

    public void Dispose() => _session?.Dispose();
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

        // 2. Check explicit non-pixel self-disclosure hints first (e.g. user explicitly named/captioned
        //    the upload as a private/intimate/AI-edited photo rather than a text threat screenshot).
        var backupResult = await _backupGate.EvaluateAsync(imageBytes, context, cancellationToken);
        if (string.Equals(backupResult.ReasonCode, "explicit_sensitive_media_indicator", StringComparison.Ordinal))
        {
            return new IntakeSensitiveMediaAssessment(
                SensitiveMediaDecision.Sensitive,
                backupResult.ReasonCode);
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

        // 4. Backup heuristic layer ONLY as a precautionary hold in minor or intimate/AI-photo
        //    conversations (do NOT let the naive PNG skin-pixel heuristic override a healthy neural
        //    classifier on ordinary safe uploads such as warm-wallpaper chats, wood/sand scenes, or pets).
        if (context.IsMinorConversation || context.HasIntimateOrAiPhotoContext)
        {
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
