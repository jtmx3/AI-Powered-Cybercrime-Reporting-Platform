using System.Text;
using ACCP.OllamaGateway;

namespace ACCP.Tests;

public sealed class OllamaGatewayRequestValidatorTests
{
    private const string ExpectedModel = "qwen3.5:4b-q4_K_M";

    [Fact]
    public void IsAllowedChatRequest_AcceptsValidatedRequestWithThinkingDisabled()
    {
        var payload = Encoding.UTF8.GetBytes(CreateRequest("\"think\":false"));

        Assert.True(OllamaGatewayRequestValidator.IsAllowedChatRequest(payload, ExpectedModel));
    }

    [Theory]
    [InlineData("\"think\":true")]
    [InlineData("\"think\":null")]
    [InlineData("\"think\":\"false\"")]
    public void IsAllowedChatRequest_RejectsRequestsThatDoNotExplicitlyDisableThinking(string thinkProperty)
    {
        var payload = Encoding.UTF8.GetBytes(CreateRequest(thinkProperty));

        Assert.False(OllamaGatewayRequestValidator.IsAllowedChatRequest(payload, ExpectedModel));
    }

    [Fact]
    public void IsAllowedChatRequest_RejectsMissingThinkField()
    {
        var payload = Encoding.UTF8.GetBytes(CreateRequest(thinkProperty: null));

        Assert.False(OllamaGatewayRequestValidator.IsAllowedChatRequest(payload, ExpectedModel));
    }

    [Fact]
    public void IsAllowedChatRequest_RejectsUnknownRequestFields()
    {
        var payload = Encoding.UTF8.GetBytes(CreateRequest("\"think\":false", "\"keep_alive\":\"5m\","));

        Assert.False(OllamaGatewayRequestValidator.IsAllowedChatRequest(payload, ExpectedModel));
    }

    [Fact]
    public void IsAllowedChatRequest_RejectsAnotherModel()
    {
        var payload = Encoding.UTF8.GetBytes(CreateRequest("\"think\":false", model: "accp-jais:latest"));

        Assert.False(OllamaGatewayRequestValidator.IsAllowedChatRequest(payload, ExpectedModel));
    }

    private static string CreateRequest(
        string? thinkProperty,
        string extraProperty = "",
        string model = ExpectedModel)
    {
        var think = thinkProperty is null ? string.Empty : $"{thinkProperty},";
        return $$"""
        {
          "model": "{{model}}",
          "stream": false,
          "format": "json",
          {{think}}
          {{extraProperty}}
          "messages": [{ "role": "user", "content": "مرحبا" }],
          "options": { "num_predict": 32, "temperature": 0.2 }
        }
        """;
    }
}
