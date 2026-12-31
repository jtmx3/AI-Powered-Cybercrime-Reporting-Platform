using System.Text;
using System.Text.RegularExpressions;
using ACCP.Application.Security;

namespace ACCP.Infrastructure.Security;

/// <summary>
/// Redacts high-risk PII and credentials (emails, phone numbers, national IDs,
/// payment card numbers, IBANs, bearer/API tokens, and OTPs) before logging or AI processing.
/// Supports ASCII, Arabic-Indic (٠-٩), and Extended Arabic-Indic (۰-۹) numerals,
/// Arabic-adjacent emails, spaced/hyphenated IBANs, and fail-closed timeout handling.
/// </summary>
public sealed partial class PiiMaskingService : IPiiMaskingService
{
    public const string TimeoutFallbackRedaction = "[REDACTED_TEXT]";

    public string MaskSensitiveText(string? input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return string.Empty;
        }

        try
        {
            var text = input;

            // 1. Bearer tokens / Brevo / OpenAI / generic API keys.
            text = SecretTokenRegex().Replace(text, "[REDACTED_TOKEN]");

            // 2. IBAN numbers (including Jordan JOxx..., compact or space/hyphen-grouped)
            //    run BEFORE card-number scanning so digit groups inside spaced IBANs are not partially eaten.
            text = IbanRegex().Replace(text, match =>
                IsPlausibleIban(match.Value) ? "[REDACTED_IBAN]" : match.Value);

            // 3. Payment card numbers (13-19 ASCII or Arabic-Indic digits, optional spaces/hyphens, Luhn verified),
            //    excluding ISO date-time stamps such as "2026-12-23 162243" in screenshot filenames.
            text = CardCandidateRegex().Replace(text, match =>
            {
                if (LooksLikeIsoDateTimeStamp(match.Value))
                {
                    return match.Value;
                }

                var digits = ExtractAsciiDigits(match.Value);
                return digits.Length is >= 13 and <= 19 && PassesLuhn(digits)
                    ? "[REDACTED_CARD]"
                    : match.Value;
            });

            // 4. Email addresses (including emails directly adjacent to Arabic text).
            text = EmailRegex().Replace(text, match => MaskEmail(match.Value) ?? "[REDACTED_EMAIL]");

            // 5. Jordanian & international phone numbers (ASCII & Arabic-Indic digits, compact or space/hyphen-grouped).
            text = PhoneRegex().Replace(text, match =>
                IsPlausiblePhoneNumber(match.Value) ? "[REDACTED_PHONE]" : match.Value);

            // 6. Explicit password / OTP / PIN disclosures in text (with or without ':'/'=').
            text = SecretFieldRegex().Replace(text, "$1: [REDACTED_SECRET]");
            text = OtpWhitespaceRegex().Replace(text, "$1[REDACTED_SECRET]");

            // 7. 10-digit national IDs (ASCII & Arabic-Indic digits) when not part of a case number or GUID.
            text = NationalIdRegex().Replace(text, "[REDACTED_ID]");

            return text;
        }
        catch (RegexMatchTimeoutException)
        {
            // Fail closed on regex timeout rather than crashing the request or leaking unmasked PII.
            return TimeoutFallbackRedaction;
        }
    }

    public string? MaskEmail(string? email)
    {
        if (string.IsNullOrWhiteSpace(email))
        {
            return null;
        }

        var trimmed = email.Trim();
        var atIndex = trimmed.IndexOf('@');
        if (atIndex <= 0 || atIndex >= trimmed.Length - 1)
        {
            return "[REDACTED_EMAIL]";
        }

        var local = trimmed[..atIndex];
        var domain = trimmed[(atIndex + 1)..];
        var visible = local.Length <= 2 ? local[..1] : local[..2];
        return $"{visible}***@{domain}";
    }

    private static string ExtractAsciiDigits(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (var ch in value)
        {
            var digit = ToAsciiDigit(ch);
            if (digit >= 0)
            {
                sb.Append((char)('0' + digit));
            }
        }

        return sb.ToString();
    }

    private static int ToAsciiDigit(char ch) => ch switch
    {
        >= '0' and <= '9' => ch - '0',
        >= '٠' and <= '٩' => ch - '٠',
        >= '۰' and <= '۹' => ch - '۰',
        _ => -1
    };

    private static bool LooksLikeIsoDateTimeStamp(string candidate)
    {
        var normalized = new StringBuilder(candidate.Length);
        foreach (var ch in candidate)
        {
            var digit = ToAsciiDigit(ch);
            normalized.Append(digit >= 0 ? (char)('0' + digit) : ch);
        }

        return IsoDateTimeStampRegex().IsMatch(normalized.ToString().Trim());
    }

    private static bool IsPlausiblePhoneNumber(string candidate)
    {
        if (LooksLikeIsoDateTimeStamp(candidate))
        {
            return false;
        }

        var digits = ExtractAsciiDigits(candidate);
        return digits.Length is >= 8 and <= 15;
    }

    private static bool IsPlausibleIban(string candidate)
    {
        var alnumCount = 0;
        var digitCount = 0;
        foreach (var ch in candidate)
        {
            if (ch is ' ' or '-')
            {
                continue;
            }

            alnumCount++;
            if (ToAsciiDigit(ch) >= 0)
            {
                digitCount++;
            }
        }

        return alnumCount is >= 15 and <= 34 && digitCount >= 6;
    }

    private static bool PassesLuhn(string digits)
    {
        var sum = 0;
        var alternate = false;
        for (var i = digits.Length - 1; i >= 0; i--)
        {
            var n = digits[i] - '0';
            if (alternate)
            {
                n *= 2;
                if (n > 9) n -= 9;
            }
            sum += n;
            alternate = !alternate;
        }
        return sum % 10 == 0;
    }

    [GeneratedRegex(@"^(?:19|20)\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])[ T]\d{4,6}$", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex IsoDateTimeStampRegex();

    [GeneratedRegex(@"(?i)\b(?:bearer\s+[A-Za-z0-9\-._~+/]+=*|xkeysib-[A-Za-z0-9\-]+|xsmtpsib-[A-Za-z0-9\-]+|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,})\b", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex SecretTokenRegex();

    [GeneratedRegex(@"(?<![A-Za-z0-9٠-٩۰-۹])(?:[0-9٠-٩۰-۹][ -]?){13,19}(?![A-Za-z0-9٠-٩۰-۹])", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex CardCandidateRegex();

    [GeneratedRegex(@"(?i)(?<![A-Za-z0-9])[A-Z]{2}[0-9٠-٩۰-۹]{2}(?:[A-Z0-9٠-٩۰-۹]{11,30}|(?:[ \-][A-Z0-9٠-٩۰-۹]{2,6}){2,8})(?![A-Za-z0-9])", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex IbanRegex();

    [GeneratedRegex(@"(?<![A-Za-z0-9._%+\-*])[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}(?![A-Za-z0-9])", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex EmailRegex();

    [GeneratedRegex(@"(?<![A-Za-z0-9٠-٩۰-۹])(?:\+[9٩۹][6٦۶][2٢۲]|[0٠۰]{2}[9٩۹][6٦۶][2٢۲]|[0٠۰])[ \-]?[7٧۷][789٧٨٩۷۸۹](?:[ \-]?[0-9٠-٩۰-۹]){7}(?![A-Za-z0-9٠-٩۰-۹])|(?<![A-Za-z0-9٠-٩۰-۹])\+[0-9٠-٩۰-۹]{1,3}(?:[ \-]?[0-9٠-٩۰-۹]){7,12}(?![A-Za-z0-9٠-٩۰-۹])", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex PhoneRegex();

    [GeneratedRegex(@"(?i)\b(password|passwd|otp|pin|كلمة\s*المرور|الرقم\s*السري|رمز\s*التحقق)\s*[:=]\s*\S+", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex SecretFieldRegex();

    [GeneratedRegex(@"(?i)((?:رمز\s*(?:التحقق|التفعيل|التأكيد|الدخول|سري|PIN|OTP)|كود\s*(?:التحقق|التفعيل)|الرقم\s*السري|الرمز|رمز|الكود|كود|OTP|PIN|verification\s*code|passcode)(?:[\s:=()\[\]«»""'\-]|(?:هو|مخفي|محجوب|سري|مؤقت|OTP|PIN)){1,20})(?:[0-9٠-٩۰-۹]{4,8})(?![0-9٠-٩۰-۹])", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex OtpWhitespaceRegex();

    [GeneratedRegex(@"(?<![A-Za-z0-9٠-٩۰-۹\-])[0-9٠-٩۰-۹]{10}(?![A-Za-z0-9٠-٩۰-۹\-])", RegexOptions.Compiled, matchTimeoutMilliseconds: 500)]
    private static partial Regex NationalIdRegex();
}
