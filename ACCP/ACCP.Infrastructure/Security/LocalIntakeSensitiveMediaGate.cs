using System.Buffers.Binary;
using System.IO.Compression;
using ACCP.Application.Chat;

namespace ACCP.Infrastructure.Security;

/// <summary>
/// Pure-.NET, local-only, fail-closed sensitive-media screening gate executed BEFORE
/// image persistence, thumbnail rendering, or multimodal LLM vision analysis.
///
/// Honest capability & limitation boundary:
/// - This component performs local metadata/context screening plus managed PNG pixel
///   distribution analysis (skin-tone dominance vs uniform UI screenshot ratio) with
///   zero external API calls and zero extra runtime dependencies.
/// - It is NOT a trained neural photographic NSFW/CSAM detector and CANNOT guarantee
///   100% detection of arbitrary real photographs uploaded without context cues.
/// - It may produce conservative false positives on non-text photos in minor or
///   intimate-extortion conversations by design (fail-closed).
/// - Because it implements <see cref="IIntakeSensitiveMediaGate"/>, a dedicated local
///   ONNX neural classifier (e.g., NudeNet/Falconsai via Microsoft.ML.OnnxRuntime)
///   can be plugged in without changing callers or database schema.
/// </summary>
public sealed class LocalIntakeSensitiveMediaGate : IIntakeSensitiveMediaGate
{
    private const int MaximumDecodedPngBytes = 32 * 1024 * 1024;

    private static readonly string[] ExplicitSafeTextEvidenceHints =
    [
        "محادثة", "محادثه", "رسالة التهديد", "رساله التهديد", "تهديد نصي", "رسائل التهديد",
        "اشعار التحويل", "اشعار بنكي", "ايصال", "كشف حساب", "لقطة المحادثة", "لقطه المحادثه",
        "chat", "receipt", "bank_otp", "cliq", "threat_chat", "threat_money", "dm"
    ];

    private static readonly string[] SensitiveFilenameOrCaptionHints =
    [
        "عاري", "عارية", "عاريه", "اباحي", "اباحية", "اباحيه", "حميم", "حميمة", "حميمه",
        "صورة خاصة", "صوره خاصه", "صوري الخاصة", "صوري الخاصه", "صور خاصة", "صور خاصه",
        "صورة معدلة", "صوره معدله", "صورة مفبركة", "صوره مفبركه", "الصورة المعدلة", "الصوره المعدله",
        "صورة اختبار اصطناعية معدلة", "معدله بالذكاء", "معدلة بالذكاء",
        "nude", "nsfw", "explicit", "intimate", "sensitive", "abstract_sensitive",
        "deepfake_photo", "synthetic_ai_labeled", "ai_labeled"
    ];

    /// <summary>
    /// Fast, zero-decode filename/caption self-disclosure check so callers with an active ONNX
    /// classifier do not decode full PNG pixel buffers unless a precautionary pixel check is needed (NEW-M-09).
    /// </summary>
    public IntakeSensitiveMediaAssessment? EvaluateExplicitTextHints(IntakeSensitiveMediaContext context)
    {
        var normalizedFile = IntakeConversationState.NormalizeArabic(Path.GetFileNameWithoutExtension(context.OriginalFileName ?? string.Empty));
        var normalizedCaption = IntakeConversationState.NormalizeArabic(context.MessageCaption ?? string.Empty);

        var fileLooksLikeTextEvidence = ContainsAny(normalizedFile, ExplicitSafeTextEvidenceHints);
        var captionLooksLikeTextEvidence = ContainsAny(normalizedCaption, ExplicitSafeTextEvidenceHints);
        var fileLooksSensitive = ContainsAny(normalizedFile, SensitiveFilenameOrCaptionHints);
        var captionLooksSensitive = ContainsAny(normalizedCaption, SensitiveFilenameOrCaptionHints);

        if ((fileLooksSensitive && !fileLooksLikeTextEvidence) ||
            (captionLooksSensitive && !captionLooksLikeTextEvidence && !fileLooksLikeTextEvidence))
        {
            return new IntakeSensitiveMediaAssessment(
                SensitiveMediaDecision.Sensitive,
                "explicit_sensitive_media_indicator");
        }

        return null;
    }

    public Task<IntakeSensitiveMediaAssessment> EvaluateAsync(
        ReadOnlyMemory<byte> imageBytes,
        IntakeSensitiveMediaContext context,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (imageBytes.IsEmpty)
        {
            return Task.FromResult(new IntakeSensitiveMediaAssessment(
                SensitiveMediaDecision.Uncertain,
                "empty_image_payload"));
        }

        // 1. Explicit sensitive/intimate/AI-edited image indicator (unless explicitly a text-only chat/receipt screenshot)
        if (EvaluateExplicitTextHints(context) is { } explicitHit)
        {
            return Task.FromResult(explicitHit);
        }

        var normalizedFile = IntakeConversationState.NormalizeArabic(Path.GetFileNameWithoutExtension(context.OriginalFileName ?? string.Empty));
        var normalizedCaption = IntakeConversationState.NormalizeArabic(context.MessageCaption ?? string.Empty);
        var fileLooksLikeTextEvidence = ContainsAny(normalizedFile, ExplicitSafeTextEvidenceHints);
        var captionLooksLikeTextEvidence = ContainsAny(normalizedCaption, ExplicitSafeTextEvidenceHints);

        // 2. Local managed PNG pixel analysis (skin-tone dominance vs uniform UI screenshot ratio)
        var span = imageBytes.Span;
        if (IsPng(span))
        {
            if (TryAnalyzePngPixels(span, out var stats))
            {
                // High warm-skin dominance without UI screenshot background -> Sensitive
                if (stats.SkinToneRatio >= 0.35 && stats.UiBackgroundRatio < 0.45)
                {
                    return Task.FromResult(new IntakeSensitiveMediaAssessment(
                        SensitiveMediaDecision.Sensitive,
                        "local_skin_dominant_media"));
                }

                // Stricter fail-closed threshold for minors or intimate/AI-photo extortion conversations
                if ((context.IsMinorConversation || context.HasIntimateOrAiPhotoContext) &&
                    stats.SkinToneRatio >= 0.20 && stats.UiBackgroundRatio < 0.55)
                {
                    return Task.FromResult(new IntakeSensitiveMediaAssessment(
                        SensitiveMediaDecision.Sensitive,
                        "minor_or_intimate_context_skin_signal"));
                }

                return Task.FromResult(new IntakeSensitiveMediaAssessment(
                    SensitiveMediaDecision.SafeForTextAnalysis,
                    "local_png_verified_non_skin_dominant"));
            }

            // Corrupted/unsupported PNG pixel encoding in minor/intimate context -> fail-closed Uncertain
            if (context.IsMinorConversation || context.HasIntimateOrAiPhotoContext)
            {
                return Task.FromResult(new IntakeSensitiveMediaAssessment(
                    SensitiveMediaDecision.Uncertain,
                    "unverified_png_in_sensitive_context"));
            }
        }
        else if (context.IsMinorConversation || context.HasIntimateOrAiPhotoContext)
        {
            // Non-PNG photographic formats (JPEG/WEBP) cannot be pixel-verified by the lightweight managed PNG scanner.
            // Fail closed in minor or intimate/AI-photo extortion conversations unless clearly marked as a text chat/receipt.
            if (!fileLooksLikeTextEvidence && !captionLooksLikeTextEvidence)
            {
                return Task.FromResult(new IntakeSensitiveMediaAssessment(
                    SensitiveMediaDecision.Uncertain,
                    "unverified_photo_format_in_minor_or_intimate_context"));
            }
        }

        return Task.FromResult(new IntakeSensitiveMediaAssessment(
            SensitiveMediaDecision.SafeForTextAnalysis,
            "local_gate_passed"));
    }

    private readonly record struct PixelStats(double SkinToneRatio, double UiBackgroundRatio);

    private static bool IsPng(ReadOnlySpan<byte> bytes) =>
        bytes.Length >= 33 &&
        bytes[0] == 0x89 && bytes[1] == 0x50 && bytes[2] == 0x4E && bytes[3] == 0x47 &&
        bytes[4] == 0x0D && bytes[5] == 0x0A && bytes[6] == 0x1A && bytes[7] == 0x0A;

    private static bool TryAnalyzePngPixels(ReadOnlySpan<byte> png, out PixelStats stats)
    {
        stats = default;
        try
        {
            int width = 0, height = 0;
            byte bitDepth = 0, colorType = 0, interlace = 0;
            using var idat = new MemoryStream();

            int offset = 8;
            while (offset + 12 <= png.Length)
            {
                uint len = BinaryPrimitives.ReadUInt32BigEndian(png.Slice(offset, 4));
                var type = png.Slice(offset + 4, 4);
                int dataStart = offset + 8;
                if (len > int.MaxValue || dataStart + (int)len + 4 > png.Length)
                    return false;

                var chunkData = png.Slice(dataStart, (int)len);
                if (type[0] == 'I' && type[1] == 'H' && type[2] == 'D' && type[3] == 'R' && len >= 13)
                {
                    width = (int)BinaryPrimitives.ReadUInt32BigEndian(chunkData.Slice(0, 4));
                    height = (int)BinaryPrimitives.ReadUInt32BigEndian(chunkData.Slice(4, 4));
                    bitDepth = chunkData[8];
                    colorType = chunkData[9];
                    interlace = chunkData[12];
                }
                else if (type[0] == 'I' && type[1] == 'D' && type[2] == 'A' && type[3] == 'T')
                {
                    idat.Write(chunkData);
                }
                else if (type[0] == 'I' && type[1] == 'E' && type[2] == 'N' && type[3] == 'D')
                {
                    break;
                }

                offset = dataStart + (int)len + 4;
            }

            // Support standard non-interlaced 8-bit RGB (2) or RGBA (6) PNGs
            if (width <= 0 || height <= 0 || width > 4096 || height > 4096 ||
                bitDepth != 8 || (colorType != 2 && colorType != 6) || interlace != 0 || idat.Length == 0)
            {
                return false;
            }

            int bpp = colorType == 6 ? 4 : 3;
            long stride = 1L + ((long)width * bpp);
            long totalExpected = stride * height;
            if (totalExpected <= 0 || totalExpected > MaximumDecodedPngBytes)
                return false;

            idat.Position = 0;
            using var zlib = new ZLibStream(idat, CompressionMode.Decompress);
            var raw = new byte[totalExpected];
            int readTotal = 0;
            while (readTotal < raw.Length)
            {
                int r = zlib.Read(raw, readTotal, raw.Length - readTotal);
                if (r <= 0) break;
                readTotal += r;
            }
            if (readTotal < raw.Length)
                return false;

            // Reconstruct scanlines (PNG filters 0..4) and sample pixels
            var prev = new byte[width * bpp];
            var curr = new byte[width * bpp];
            int stepY = Math.Max(1, height / 64);
            int stepX = Math.Max(1, width / 64);
            int sampled = 0;
            int skinCount = 0;
            int uiBgCount = 0;

            for (int y = 0; y < height; y++)
            {
                int rowOffset = (int)(y * stride);
                byte filter = raw[rowOffset];
                int rowLen = width * bpp;

                for (int i = 0; i < rowLen; i++)
                {
                    byte x = raw[rowOffset + 1 + i];
                    byte a = i >= bpp ? curr[i - bpp] : (byte)0;
                    byte b = prev[i];
                    byte c = i >= bpp ? prev[i - bpp] : (byte)0;

                    curr[i] = filter switch
                    {
                        0 => x,
                        1 => (byte)(x + a),
                        2 => (byte)(x + b),
                        3 => (byte)(x + ((a + b) >> 1)),
                        4 => (byte)(x + Paeth(a, b, c)),
                        _ => x
                    };
                }

                if (y % stepY == 0)
                {
                    for (int x = 0; x < width; x += stepX)
                    {
                        int p = x * bpp;
                        byte r = curr[p];
                        byte g = curr[p + 1];
                        byte b = curr[p + 2];
                        sampled++;

                        if (IsWarmSkinTone(r, g, b))
                            skinCount++;

                        if (IsUniformUiBackground(r, g, b))
                            uiBgCount++;
                    }
                }

                Buffer.BlockCopy(curr, 0, prev, 0, rowLen);
            }

            if (sampled == 0) return false;
            stats = new PixelStats((double)skinCount / sampled, (double)uiBgCount / sampled);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static byte Paeth(byte a, byte b, byte c)
    {
        int p = a + b - c;
        int pa = Math.Abs(p - a);
        int pb = Math.Abs(p - b);
        int pc = Math.Abs(p - c);
        if (pa <= pb && pa <= pc) return a;
        return pb <= pc ? b : c;
    }

    private static bool IsWarmSkinTone(byte r, byte g, byte b)
    {
        if (r <= 110 || g <= 55 || b <= 35) return false;
        if (r <= g || r <= b) return false;
        int max = Math.Max(r, Math.Max(g, b));
        int min = Math.Min(r, Math.Min(g, b));
        if (max - min < 22 || Math.Abs(r - g) < 16) return false;

        // Standard YCbCr skin-tone cluster (excludes WhatsApp #ECE5DD beige which has low saturation max-min=15)
        double cb = 128.0 - (0.168736 * r) - (0.331264 * g) + (0.5 * b);
        double cr = 128.0 + (0.5 * r) - (0.418688 * g) - (0.081312 * b);
        return cb is >= 77.0 and <= 127.0 && cr is >= 133.0 and <= 173.0;
    }

    private static bool IsUniformUiBackground(byte r, byte g, byte b)
    {
        int max = Math.Max(r, Math.Max(g, b));
        int min = Math.Min(r, Math.Min(g, b));
        // Neutral light UI (white, gray, WhatsApp chat beige #ECE5DD) or dark-mode charcoal UI
        return (max - min <= 20) && (min >= 200 || max <= 45);
    }

    private static bool ContainsAny(string value, string[] markers) =>
        !string.IsNullOrWhiteSpace(value) &&
        markers.Any(m => value.Contains(m, StringComparison.OrdinalIgnoreCase));
}
