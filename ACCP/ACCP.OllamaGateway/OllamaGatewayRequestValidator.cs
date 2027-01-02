using System.Text.Json;

namespace ACCP.OllamaGateway;

public static class OllamaGatewayRequestValidator
{
    public const int MaxTextRequestBytes = 384 * 1024;
    public const int MaxVisionRequestBytes = 6 * 1024 * 1024;
    private const int MaxVisionImages = 2;
    private const int MaxVisionBase64Characters = 5_800_000;

    public static bool IsAllowedChatRequest(
        byte[] payload,
        string expectedModel,
        string? expectedVisionModel = null)
    {
        ArgumentNullException.ThrowIfNull(payload);
        ArgumentNullException.ThrowIfNull(expectedModel);

        if (payload.Length == 0 || payload.Length > MaxVisionRequestBytes)
            return false;

        try
        {
            // L-01: Reject duplicate JSON object property names to prevent parser-differential attacks
            // between .NET JsonDocument and Ollama's Go JSON decoder.
            if (HasDuplicateJsonKeys(payload))
                return false;

            using var document = JsonDocument.Parse(payload);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object ||
                root.EnumerateObject().Any(property =>
                    property.Name is not ("model" or "stream" or "format" or "think" or "messages" or "options")) ||
                !root.TryGetProperty("model", out var modelElement) ||
                modelElement.ValueKind != JsonValueKind.String ||
                !root.TryGetProperty("stream", out var streamElement) ||
                streamElement.ValueKind != JsonValueKind.False ||
                !root.TryGetProperty("think", out var thinkElement) ||
                thinkElement.ValueKind != JsonValueKind.False ||
                !root.TryGetProperty("messages", out var messages) ||
                messages.ValueKind != JsonValueKind.Array ||
                messages.GetArrayLength() is < 1 or > 25)
                return false;

            var hasImages = false;
            var totalCharacters = 0;
            var totalImageBase64Chars = 0;
            var messageIndex = 0;

            foreach (var message in messages.EnumerateArray())
            {
                if (message.ValueKind != JsonValueKind.Object ||
                    message.EnumerateObject().Any(p => p.Name is not ("role" or "content" or "images")) ||
                    !message.TryGetProperty("role", out var role) ||
                    role.ValueKind != JsonValueKind.String ||
                    role.GetString() is not ("system" or "user" or "assistant") ||
                    !message.TryGetProperty("content", out var content) ||
                    content.ValueKind != JsonValueKind.String)
                    return false;

                var roleValue = role.GetString();

                // L-01: Permit at most one "system" message and ONLY at index 0.
                if (string.Equals(roleValue, "system", StringComparison.Ordinal) && messageIndex != 0)
                    return false;

                totalCharacters += content.GetString()?.Length ?? 0;
                if (totalCharacters > 100_000)
                    return false;

                if (message.TryGetProperty("images", out var imagesElement))
                {
                    if (!string.Equals(roleValue, "user", StringComparison.Ordinal) ||
                        imagesElement.ValueKind != JsonValueKind.Array ||
                        imagesElement.GetArrayLength() is < 1 or > MaxVisionImages)
                        return false;

                    hasImages = true;
                    foreach (var img in imagesElement.EnumerateArray())
                    {
                        if (img.ValueKind != JsonValueKind.String)
                            return false;

                        var b64 = img.GetString();
                        if (string.IsNullOrWhiteSpace(b64))
                            return false;

                        totalImageBase64Chars += b64.Length;
                        if (totalImageBase64Chars > MaxVisionBase64Characters)
                            return false;

                        // L-01: Validate Base64 encoding and PNG/JPEG/WebP image magic header bytes.
                        if (!IsValidBase64ImagePayload(b64))
                            return false;
                    }
                }

                messageIndex++;
            }

            var requestedModel = modelElement.GetString();
            if (hasImages)
            {
                // Vision requests: single user message with 1..2 base64 images, allowed vision model,
                // optional format (omitted or "json"), thinking explicitly false.
                var allowedVisionModel = string.IsNullOrWhiteSpace(expectedVisionModel)
                    ? expectedModel
                    : expectedVisionModel;

                if (messages.GetArrayLength() != 1 ||
                    !string.Equals(requestedModel, allowedVisionModel, StringComparison.Ordinal))
                    return false;

                if (root.TryGetProperty("format", out var visionFormat) &&
                    (visionFormat.ValueKind != JsonValueKind.String ||
                     !string.Equals(visionFormat.GetString(), "json", StringComparison.OrdinalIgnoreCase)))
                    return false;
            }
            else
            {
                // Text chat requests: strict 384 KB ceiling, exact text model, format:"json" required.
                if (payload.Length > MaxTextRequestBytes ||
                    !string.Equals(requestedModel, expectedModel, StringComparison.Ordinal) ||
                    !root.TryGetProperty("format", out var formatElement) ||
                    formatElement.ValueKind != JsonValueKind.String ||
                    !string.Equals(formatElement.GetString(), "json", StringComparison.OrdinalIgnoreCase))
                    return false;
            }

            if (!root.TryGetProperty("options", out var options) ||
                options.ValueKind != JsonValueKind.Object ||
                options.EnumerateObject().Any(property =>
                    property.Name is not ("num_predict" or "temperature")) ||
                !options.TryGetProperty("num_predict", out var numPredict) ||
                !numPredict.TryGetInt32(out var tokenLimit) ||
                tokenLimit is <= 0 or > 768 ||
                !options.TryGetProperty("temperature", out var temperature) ||
                !temperature.TryGetDouble(out var temperatureValue))
                return false;

            return temperatureValue is >= 0 and <= 1;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static bool HasDuplicateJsonKeys(ReadOnlySpan<byte> payload)
    {
        var reader = new Utf8JsonReader(payload, new JsonReaderOptions
        {
            CommentHandling = JsonCommentHandling.Disallow,
            AllowTrailingCommas = false,
            MaxDepth = 16
        });

        var objectKeys = new Stack<HashSet<string>>();
        while (reader.Read())
        {
            switch (reader.TokenType)
            {
                case JsonTokenType.StartObject:
                    objectKeys.Push(new HashSet<string>(StringComparer.Ordinal));
                    break;
                case JsonTokenType.EndObject:
                    if (objectKeys.Count > 0)
                        objectKeys.Pop();
                    break;
                case JsonTokenType.PropertyName:
                    var name = reader.GetString() ?? string.Empty;
                    if (objectKeys.Count > 0 && !objectKeys.Peek().Add(name))
                        return true;
                    break;
            }
        }

        return false;
    }

    public static bool TryExtractImageScreenPayload(
        byte[] payload,
        out byte[] imageBytes)
    {
        imageBytes = [];
        ArgumentNullException.ThrowIfNull(payload);

        if (payload.Length == 0 || payload.Length > MaxVisionRequestBytes)
            return false;

        try
        {
            if (HasDuplicateJsonKeys(payload))
                return false;

            using var document = JsonDocument.Parse(payload);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object ||
                root.EnumerateObject().Any(property => property.Name is not "imageBase64") ||
                !root.TryGetProperty("imageBase64", out var b64Element) ||
                b64Element.ValueKind != JsonValueKind.String)
                return false;

            var b64 = b64Element.GetString();
            if (string.IsNullOrWhiteSpace(b64) || b64.Length > MaxVisionBase64Characters)
                return false;

            return TryDecodeValidImagePayload(b64, out imageBytes);
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static bool IsValidBase64ImagePayload(string base64) =>
        TryDecodeValidImagePayload(base64, out _);

    private static bool TryDecodeValidImagePayload(string base64, out byte[] decodedBytes)
    {
        decodedBytes = [];
        var maxDecodedLength = ((base64.Length / 4) * 3) + 4;
        if (maxDecodedLength <= 0 || maxDecodedLength > 4_500_000)
            return false;

        var buffer = new byte[maxDecodedLength];
        if (!Convert.TryFromBase64String(base64, buffer, out var bytesWritten) || bytesWritten < 3)
            return false;

        var span = buffer.AsSpan(0, bytesWritten);
        bool isPng = span.Length >= 8
            && span[0] == 0x89 && span[1] == 0x50 && span[2] == 0x4E && span[3] == 0x47
            && span[4] == 0x0D && span[5] == 0x0A && span[6] == 0x1A && span[7] == 0x0A;
        bool isJpeg = span.Length >= 3
            && span[0] == 0xFF && span[1] == 0xD8 && span[2] == 0xFF;
        bool isWebp = span.Length >= 12
            && span[0] == 0x52 && span[1] == 0x49 && span[2] == 0x46 && span[3] == 0x46
            && span[8] == 0x57 && span[9] == 0x45 && span[10] == 0x50 && span[11] == 0x42;

        if (!(isPng || isJpeg || isWebp))
            return false;

        decodedBytes = bytesWritten == buffer.Length ? buffer : span.ToArray();
        return true;
    }

    public static bool TryExtractAudioTranscribePayload(
        byte[] payload,
        out byte[] audioBytes,
        out string extension)
    {
        audioBytes = [];
        extension = string.Empty;
        ArgumentNullException.ThrowIfNull(payload);

        if (payload.Length == 0 || payload.Length > MaxVisionRequestBytes)
            return false;

        try
        {
            if (HasDuplicateJsonKeys(payload))
                return false;

            using var document = JsonDocument.Parse(payload);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object ||
                root.EnumerateObject().Any(property => property.Name is not ("audioBase64" or "extension")) ||
                !root.TryGetProperty("audioBase64", out var b64Element) ||
                b64Element.ValueKind != JsonValueKind.String ||
                !root.TryGetProperty("extension", out var extElement) ||
                extElement.ValueKind != JsonValueKind.String)
                return false;

            var ext = (extElement.GetString() ?? string.Empty).Trim().ToLowerInvariant();
            if (ext is not (".wav" or ".mp3" or ".ogg" or ".oga" or ".webm" or ".m4a"))
                return false;

            var b64 = b64Element.GetString();
            if (string.IsNullOrWhiteSpace(b64) || b64.Length > MaxVisionBase64Characters)
                return false;

            if (!TryDecodeValidAudioPayload(b64, ext, out audioBytes))
                return false;

            extension = ext;
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static bool TryDecodeValidAudioPayload(string base64, string extension, out byte[] decodedBytes)
    {
        decodedBytes = [];
        var maxDecodedLength = ((base64.Length / 4) * 3) + 4;
        if (maxDecodedLength <= 0 || maxDecodedLength > 4_500_000)
            return false;

        var buffer = new byte[maxDecodedLength];
        if (!Convert.TryFromBase64String(base64, buffer, out var bytesWritten) || bytesWritten < 4)
            return false;

        var span = buffer.AsSpan(0, bytesWritten);
        bool matches = extension switch
        {
            ".wav" => span.Length >= 12
                && span[0] == 0x52 && span[1] == 0x49 && span[2] == 0x46 && span[3] == 0x46
                && span[8] == 0x57 && span[9] == 0x41 && span[10] == 0x56 && span[11] == 0x45,
            ".mp3" => (span.Length >= 3 && span[0] == 0x49 && span[1] == 0x44 && span[2] == 0x33)
                || (span.Length >= 2 && span[0] == 0xFF && (span[1] & 0xE0) == 0xE0),
            ".ogg" or ".oga" => span.Length >= 4
                && span[0] == 0x4F && span[1] == 0x67 && span[2] == 0x67 && span[3] == 0x53,
            ".webm" => span.Length >= 4
                && span[0] == 0x1A && span[1] == 0x45 && span[2] == 0xDF && span[3] == 0xA3,
            ".m4a" => span.Length >= 8
                && span[4] == 0x66 && span[5] == 0x74 && span[6] == 0x79 && span[7] == 0x70,
            _ => false
        };

        if (!matches)
            return false;

        decodedBytes = bytesWritten == buffer.Length ? buffer : span.ToArray();
        return true;
    }
}
