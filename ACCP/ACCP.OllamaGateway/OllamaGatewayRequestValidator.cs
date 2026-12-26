using System.Text.Json;

namespace ACCP.OllamaGateway;

public static class OllamaGatewayRequestValidator
{
    public static bool IsAllowedChatRequest(byte[] payload, string expectedModel)
    {
        ArgumentNullException.ThrowIfNull(payload);
        ArgumentNullException.ThrowIfNull(expectedModel);

        try
        {
            using var document = JsonDocument.Parse(payload);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object ||
                root.EnumerateObject().Any(property =>
                    property.Name is not ("model" or "stream" or "format" or "think" or "messages" or "options")) ||
                !root.TryGetProperty("model", out var modelElement) ||
                modelElement.ValueKind != JsonValueKind.String ||
                !string.Equals(modelElement.GetString(), expectedModel, StringComparison.Ordinal) ||
                !root.TryGetProperty("stream", out var streamElement) ||
                streamElement.ValueKind != JsonValueKind.False ||
                !root.TryGetProperty("format", out var formatElement) ||
                formatElement.ValueKind != JsonValueKind.String ||
                !string.Equals(formatElement.GetString(), "json", StringComparison.OrdinalIgnoreCase) ||
                !root.TryGetProperty("think", out var thinkElement) ||
                thinkElement.ValueKind != JsonValueKind.False ||
                !root.TryGetProperty("messages", out var messages) ||
                messages.ValueKind != JsonValueKind.Array ||
                messages.GetArrayLength() is < 1 or > 25)
                return false;

            var totalCharacters = 0;
            foreach (var message in messages.EnumerateArray())
            {
                if (message.ValueKind != JsonValueKind.Object ||
                    !message.TryGetProperty("role", out var role) ||
                    role.ValueKind != JsonValueKind.String ||
                    role.GetString() is not ("system" or "user" or "assistant") ||
                    !message.TryGetProperty("content", out var content) ||
                    content.ValueKind != JsonValueKind.String)
                    return false;

                totalCharacters += content.GetString()?.Length ?? 0;
                if (totalCharacters > 100_000)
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
