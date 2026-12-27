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

                totalCharacters += content.GetString()?.Length ?? 0;
                if (totalCharacters > 100_000)
                    return false;

                if (message.TryGetProperty("images", out var imagesElement))
                {
                    if (!string.Equals(role.GetString(), "user", StringComparison.Ordinal) ||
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
                    }
                }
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
}
