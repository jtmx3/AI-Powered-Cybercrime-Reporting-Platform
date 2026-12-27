namespace ACCP.Application.Chat;

public enum SensitiveMediaDecision
{
    SafeForTextAnalysis = 0,
    Sensitive = 1,
    Uncertain = 2
}

public sealed record IntakeSensitiveMediaContext(
    string OriginalFileName,
    string ContentType,
    string? MessageCaption = null,
    bool IsMinorConversation = false,
    bool HasIntimateOrAiPhotoContext = false);

public sealed record IntakeSensitiveMediaAssessment(
    SensitiveMediaDecision Decision,
    string ReasonCode)
{
    public bool ShouldWithhold => Decision != SensitiveMediaDecision.SafeForTextAnalysis;
}

public static class IntakeSensitiveMediaConstants
{
    public const string WithheldSystemMarker = "[ملاحظة نظام: مرفق حساس لم يُحلّل ولم يُحفظ]";
    public const string UnavailableSystemMarker = "[ملاحظة نظام: فحص وتحليل الصور غير متاح حاليًا؛ رُفضت الصورة بأمان دون حفظها أو تحليلها]";
    public const string DecodeFailedSystemMarker = "[ملاحظة نظام: تعذر قراءة أو فحص الصورة المرفقة؛ رُفضت بأمان دون حفظها أو تحليلها]";
    public const string NonDescriptiveUiStatus = "مرفق حساس لم يُحلّل";
    public const string VisionRefusalSentinel = "[SENSITIVE_VISION_REFUSAL]";

    public const string ClassifierUnavailableReasonCode = "onnx_classifier_unavailable";
    public const string ClassifierErrorReasonCode = "onnx_classifier_error";
    public const string UiGateErrorReasonCode = "ui_gate_error";
    public const string EmptyPayloadReasonCode = "empty_image_payload";

    public static bool IsClassifierUnavailableReason(string? reasonCode) =>
        string.Equals(reasonCode, ClassifierUnavailableReasonCode, StringComparison.Ordinal);

    public static bool IsDecodeOrGateErrorReason(string? reasonCode) =>
        string.Equals(reasonCode, ClassifierErrorReasonCode, StringComparison.Ordinal) ||
        string.Equals(reasonCode, UiGateErrorReasonCode, StringComparison.Ordinal) ||
        string.Equals(reasonCode, EmptyPayloadReasonCode, StringComparison.Ordinal);
}

public sealed class SensitiveMediaWithheldException : InvalidOperationException
{
    public string ReasonCode { get; }

    public SensitiveMediaWithheldException(string reasonCode, string? message = null)
        : base(message ?? "حفاظًا على خصوصيتك وسلامتك، لم يُحفظ هذا المرفق ولم يُحلّل آليًا.")
    {
        ReasonCode = string.IsNullOrWhiteSpace(reasonCode) ? "sensitive_media_withheld" : reasonCode;
    }
}

/// <summary>
/// Local, offline-only pre-vision gate that screens uploaded intake images before
/// persistence, thumbnail rendering, or multimodal LLM analysis.
/// Fail-closed: both Sensitive and Uncertain decisions withhold the image.
/// </summary>
public interface IIntakeSensitiveMediaGate
{
    /// <summary>
    /// Indicates whether the local neural image-screening model is loaded and ready.
    /// When false, image uploads fail closed while text intake continues normally.
    /// </summary>
    bool IsImageScreeningAvailable => true;

    Task<IntakeSensitiveMediaAssessment> EvaluateAsync(
        ReadOnlyMemory<byte> imageBytes,
        IntakeSensitiveMediaContext context,
        CancellationToken cancellationToken = default);
}
