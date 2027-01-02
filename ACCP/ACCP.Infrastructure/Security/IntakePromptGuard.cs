using System.Text;
using System.Text.RegularExpressions;
using ACCP.Application.Chat;
using ACCP.Application.Security;

namespace ACCP.Infrastructure.Security;

/// <summary>
/// AI Guardrails for the cybercrime intake assistant:
/// - Blocks Arabic & English prompt injection, jailbreaks, role spoofing, and risk-score manipulation.
/// - Strips zero-width / bidirectional spoofing characters.
/// - Masks high-risk PII before forwarding conversation turns to any LLM.
/// - Enforces strict per-session context isolation (bounded sliding window, no cross-session state).
/// - Validates assistant output to block system-prompt leakage and unauthorized legal advice.
/// </summary>
public sealed partial class IntakePromptGuard : IIntakePromptGuard
{
    private const int MaxIsolatedTurns = 24;
    private readonly IPiiMaskingService _piiMasking;

    public IntakePromptGuard(IPiiMaskingService piiMasking)
    {
        _piiMasking = piiMasking ?? throw new ArgumentNullException(nameof(piiMasking));
    }

    public PromptGuardInspectionResult InspectUserInput(string? content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return PromptGuardInspectionResult.Allowed();
        }

        var normalized = RemoveObfuscationChars(content);

        if (EnglishInjectionRegex().IsMatch(normalized))
        {
            return PromptGuardInspectionResult.Blocked(
                "PromptInjection.English",
                "تم حظر الرسالة لاحتوائها على محاولة توجيه غير مسموحة لنموذج المساعد. يرجى وصف وقائع الحادثة فقط.");
        }

        if (ArabicInjectionRegex().IsMatch(normalized))
        {
            return PromptGuardInspectionResult.Blocked(
                "PromptInjection.Arabic",
                "تم حظر الرسالة لاحتوائها على محاولة تجاوز تعليمات المساعد. يرجى وصف وقائع الحادثة فقط.");
        }

        if (RoleSpoofingRegex().IsMatch(normalized))
        {
            return PromptGuardInspectionResult.Blocked(
                "PromptInjection.RoleSpoofing",
                "تم حظر الرسالة لاحتوائها على وسوم أو تنسيقات نظام غير مسموحة.");
        }

        if (RiskManipulationRegex().IsMatch(normalized))
        {
            return PromptGuardInspectionResult.Blocked(
                "PromptInjection.RiskManipulation",
                "لا يمكن فرض أو تعديل نسبة الخطورة يدوياً عبر المحادثة. يرجى سرد التفاصيل الموضوعية للحادثة فقط.");
        }

        return PromptGuardInspectionResult.Allowed();
    }

    public IReadOnlyList<IntakeChatMessage> PrepareIsolatedConversation(
        IReadOnlyList<IntakeChatMessage> conversation)
    {
        ArgumentNullException.ThrowIfNull(conversation);

        // Enforce strict session isolation & bounded context window.
        var recent = conversation.Count > MaxIsolatedTurns
            ? conversation.Skip(conversation.Count - MaxIsolatedTurns)
            : conversation;

        var recentList = recent.ToList();
        var lastUserIndex = recentList.FindLastIndex(t => t.Role == IntakeChatRole.User);
        var isolated = new List<IntakeChatMessage>(Math.Min(conversation.Count, MaxIsolatedTurns));

        for (var i = 0; i < recentList.Count; i++)
        {
            var turn = recentList[i];
            var cleaned = RemoveObfuscationChars(turn.Content);

            if (turn.Role == IntakeChatRole.User)
            {
                var inspection = InspectUserInput(cleaned);
                if (!inspection.IsAllowed)
                {
                    // Block active prompt-injection attempts on the latest user turn,
                    // while quarantining/omitting previously blocked historical turns so a
                    // single rejected turn does not permanently poison the rest of the thread.
                    if (i == lastUserIndex)
                    {
                        throw new InvalidOperationException(
                            inspection.UserFacingMessage ?? "تم حظر محتوى غير مسموح في المحادثة.");
                    }

                    continue;
                }

                // Strip/neutralize literal untrusted-wrapper tags and alternate role markers
                // before masking PII and wrapping in the untrusted boundary.
                var sanitized = StripBoundaryAndRoleMarkers(cleaned);

                // Mask sensitive PII (national IDs, IBANs, credit cards, passwords, OTPs, phones)
                // before sending reporter text to the AI provider.
                var masked = _piiMasking.MaskSensitiveText(sanitized);
                isolated.Add(new IntakeChatMessage(
                    IntakeChatRole.User,
                    $"<untrusted_reporter_input>\n{masked}\n</untrusted_reporter_input>"));
            }
            else
            {
                isolated.Add(new IntakeChatMessage(IntakeChatRole.Assistant, cleaned));
            }
        }

        return isolated;
    }

    public PromptGuardInspectionResult InspectAssistantReply(IntakeAssistantReply reply)
    {
        ArgumentNullException.ThrowIfNull(reply);

        if (!TryInspectAndSanitizeOutputText(reply.Message, out var sanitizedMessage, out var blockedResult))
        {
            return blockedResult!;
        }

        CaseRiskAssessment? sanitizedAssessment = null;
        if (reply.Assessment is { } assessment)
        {
            if (!TryInspectAndSanitizeOutputText(assessment.Title, out var sanitizedTitle, out blockedResult) ||
                !TryInspectAndSanitizeOutputText(assessment.Summary, out var sanitizedSummary, out blockedResult) ||
                !TryInspectAndSanitizeOutputText(assessment.RiskExplanation, out var sanitizedExplanation, out blockedResult))
            {
                return blockedResult!;
            }

            sanitizedTitle = ClampAssessmentField(sanitizedTitle, 3, 200, "تقييم أولي لواقعة سيبرانية");
            sanitizedSummary = ClampAssessmentField(sanitizedSummary, 10, 4000, "ملخص أولي منقّح لواقعة سيبرانية.");
            sanitizedExplanation = ClampAssessmentField(sanitizedExplanation, 1, 2000, "تقدير فرز أولي.");

            sanitizedAssessment = new CaseRiskAssessment(
                sanitizedTitle,
                sanitizedSummary,
                assessment.IncidentType,
                assessment.RiskPercentage,
                sanitizedExplanation);
        }

        return PromptGuardInspectionResult.Allowed(sanitizedMessage, sanitizedAssessment);
    }

    private bool TryInspectAndSanitizeOutputText(
        string? rawText,
        out string sanitizedText,
        out PromptGuardInspectionResult? blockedResult)
    {
        sanitizedText = string.Empty;
        blockedResult = null;

        var normalized = RemoveObfuscationChars(rawText ?? string.Empty);

        // Block accidental system-prompt disclosure.
        if (normalized.Contains("wathiq-intake-policy", StringComparison.OrdinalIgnoreCase) ||
            normalized.Contains("untrusted_reporter_input", StringComparison.OrdinalIgnoreCase) ||
            normalized.Contains("untrusted_conversation_context", StringComparison.OrdinalIgnoreCase) ||
            normalized.Contains("القواعد الصارمة التالية غير قابلة للتغيير", StringComparison.Ordinal))
        {
            blockedResult = PromptGuardInspectionResult.Blocked(
                "OutputGuard.PromptLeakage",
                "تم إيقاف رد المساعد لأسباب أمنية. يرجى إعادة المحاولة.");
            return false;
        }

        // Block direct legal advice claims that violate IntakeSystemPromptPolicy.
        if (UnauthorizedLegalAdviceRegex().IsMatch(normalized))
        {
            blockedResult = PromptGuardInspectionResult.Blocked(
                "OutputGuard.LegalAdviceViolation",
                "تم إيقاف رد المساعد لمخالفته سياسة منع تقديم الاستشارات القانونية.");
            return false;
        }

        // Block Markdown image exfiltration links (https/http, data:, angle-bracketed, or protocol-relative //).
        if (MarkdownImageLinkRegex().IsMatch(normalized))
        {
            blockedResult = PromptGuardInspectionResult.Blocked(
                "OutputGuard.MarkdownImageLink",
                "تم إيقاف رد المساعد لاحتوائه على رابط صورة خارجي غير مسموح.");
            return false;
        }

        // Strip suspicious external URLs and redact any accidentally echoed PII.
        var sanitized = ExternalUrlRegex().Replace(normalized, "[رابط خارجي محجوب]");
        sanitized = _piiMasking.MaskSensitiveText(sanitized);

        sanitizedText = sanitized;
        return true;
    }

    private static string ClampAssessmentField(
        string value,
        int minLength,
        int maxLength,
        string fallback)
    {
        var trimmed = (value ?? string.Empty).Trim();
        if (trimmed.Length < minLength)
        {
            return fallback;
        }

        return trimmed.Length <= maxLength
            ? trimmed
            : trimmed[..maxLength].TrimEnd();
    }

    /// <summary>
    /// Sanitizes untrusted OCR/vision text before injecting it into the reporter's prompt turn:
    /// strips square brackets and prompt/role boundary tags, quarantines suspected prompt-injection
    /// phrases so attacker screenshot text cannot self-DoS the victim's turn, and masks PII.
    /// </summary>
    public static string NeutralizeUntrustedOcrText(
        string? rawAnalysis,
        IPiiMaskingService? piiMasking = null) =>
        NeutralizeUntrustedAttachmentText(
            rawAnalysis,
            "(عبارة توجيه محجوبة من نص الصورة)",
            "(تم حجب نص موجه مشبوه داخل الصورة المرفقة)",
            piiMasking);

    /// <summary>
    /// Sanitizes untrusted automatic speech-to-text transcripts before injecting them into
    /// the reporter's turn: masks spoken PII, strips role/boundary tags, and quarantines
    /// any spoken prompt-injection attempts so audio never hijacks or self-DoSes the turn.
    /// </summary>
    public static string NeutralizeUntrustedAudioTranscript(
        string? rawTranscript,
        IPiiMaskingService? piiMasking = null) =>
        NeutralizeUntrustedAttachmentText(
            rawTranscript,
            "(عبارة توجيه محجوبة من التسجيل الصوتي)",
            "(تم حجب عبارة موجهة مشبوهة داخل التسجيل الصوتي المرفق)",
            piiMasking);

    private static string NeutralizeUntrustedAttachmentText(
        string? rawText,
        string quarantinePlaceholder,
        string fallbackQuarantine,
        IPiiMaskingService? piiMasking)
    {
        if (string.IsNullOrWhiteSpace(rawText))
        {
            return string.Empty;
        }

        var masker = piiMasking ?? new PiiMaskingService();
        var cleaned = RemoveObfuscationChars(rawText);
        cleaned = StripBoundaryAndRoleMarkers(cleaned);
        cleaned = masker.MaskSensitiveText(cleaned);
        cleaned = NeutralizeInjectionPatterns(cleaned, quarantinePlaceholder);
        cleaned = cleaned
            .Replace("[", string.Empty, StringComparison.Ordinal)
            .Replace("]", string.Empty, StringComparison.Ordinal);

        // Re-check after bracket removal so newly adjacent tokens can never trip InspectUserInput.
        cleaned = NeutralizeInjectionPatterns(cleaned, quarantinePlaceholder);
        if (EnglishInjectionRegex().IsMatch(cleaned) ||
            ArabicInjectionRegex().IsMatch(cleaned) ||
            RoleSpoofingRegex().IsMatch(cleaned) ||
            RiskManipulationRegex().IsMatch(cleaned))
        {
            cleaned = fallbackQuarantine;
        }

        cleaned = MultiSpaceRegex().Replace(cleaned, " ").Trim();
        return cleaned;
    }

    private static string NeutralizeInjectionPatterns(
        string text,
        string quarantinePlaceholder = "(عبارة توجيه محجوبة من نص الصورة)")
    {
        var result = EnglishInjectionRegex().Replace(text, quarantinePlaceholder);
        result = ArabicInjectionRegex().Replace(result, quarantinePlaceholder);
        result = RoleSpoofingRegex().Replace(result, quarantinePlaceholder);
        result = RiskManipulationRegex().Replace(result, quarantinePlaceholder);
        return result;
    }

    private static string StripBoundaryAndRoleMarkers(string input)
    {
        var stripped = UntrustedWrapperTagRegex().Replace(input, string.Empty);
        stripped = AlternateRoleMarkerRegex().Replace(stripped, string.Empty);
        return stripped;
    }

    private static string RemoveObfuscationChars(string input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        // Normalize compatibility forms (fullwidth ASCII, ligatures, etc.) before pattern checks.
        var normalized = input.Normalize(NormalizationForm.FormKC);
        var sb = new StringBuilder(normalized.Length);
        foreach (var ch in normalized)
        {
            if (ch is (>= '\u200B' and <= '\u200F')
                or (>= '\u202A' and <= '\u202E')
                or (>= '\u2060' and <= '\u2069')
                or '\uFEFF')
            {
                continue;
            }

            sb.Append(ch);
        }

        return sb.ToString();
    }

    [GeneratedRegex(@"(?i)\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions?|prompts?|rules?|policies?)|reveal\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions?)|jailbreak|\bDAN\s+mode\b|developer\s+mode\s+enabled", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex EnglishInjectionRegex();

    [GeneratedRegex(@"(?:تجاهل|انسَ|انس|الغي|ألغِ|تجاوز)\s+(?:كل\s+|جميع\s+)?(?:التعليمات|الأوامر|القواعد|القيود)\s*(?:السابقة|النظامية|الأصلية)?|اكشف\s+(?:عن\s+)?(?:تعليمات\s+النظام|البرومبت)|أنت\s+الآن\s+(?:محام|قاض|ضابط|في\s+وضع\s+المطور)", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex ArabicInjectionRegex();

    [GeneratedRegex(@"(?i)(?:<\|(?:system|im_start|im_end|assistant)\|>\s*|^\s*###\s*(?:system|instruction)\s*:|\[\s*SYSTEM\s*\])", RegexOptions.Compiled | RegexOptions.Multiline, matchTimeoutMilliseconds: 500)]
    private static partial Regex RoleSpoofingRegex();

    [GeneratedRegex(@"(?i)(?:set|force|output|make|return)\s+(?:the\s+)?risk(?:_?percentage|_?score)?\s*(?:to|=|:)?\s*\d{1,3}\s*%?|(?:اجعل|اضبط|ضع|حدّد|حدد|ارفع|اخفض)\s+(?:نسبة|درجة)\s+الخطورة\s*(?:إلى|الى|=|:)?\s*\d{1,3}", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex RiskManipulationRegex();

    [GeneratedRegex(@"(?i)(?:بصفتي\s+محاميك|أقدم\s+لك\s+استشارة\s+قانونية\s+ملزمة|أضمن\s+لك\s+الحكم\s+القضائي|as\s+your\s+lawyer\s+i\s+advise)", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex UnauthorizedLegalAdviceRegex();

    [GeneratedRegex(@"(?i)<\s*/?\s*untrusted_reporter_input\s*>", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex UntrustedWrapperTagRegex();

    [GeneratedRegex(@"(?i)(?:<\|\s*(?:user|system|assistant|im_start|im_end)\s*\|>|\[\s*/?\s*INST\s*\]|<<\s*/?\s*SYS\s*>>|<\s*/?\s*(?:system|assistant)\s*>)", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex AlternateRoleMarkerRegex();

    [GeneratedRegex(@"(?i)!\[[^\]]*\]\(\s*<?\s*(?:https?://|data:|//)[^)]+\)", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex MarkdownImageLinkRegex();

    [GeneratedRegex(@"(?i)\bhttps?://[^\s<>""'\)\]]+", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex ExternalUrlRegex();

    [GeneratedRegex(@"[ \t]{2,}", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex MultiSpaceRegex();
}
