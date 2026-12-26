using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace DiagSpan.Mcp;

public static class McpClientConfig
{
    private const string ServerKey = "DiagSpan";
    private const string WorkBuddyTransportType = "streamableHttp";
    private const string GenericTransportType = "http";
    private const string AuthorizationPlaceholder = "Bearer <TOKEN>";
    private const string AcceptHeaderValue = "application/json, text/event-stream";

    private static readonly JsonWriterOptions WriterOptions = new()
    {
        Indented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public static string Build(string endpoint, bool workBuddy, bool allowLanHttp = false)
    {
        if (!McpEndpointValidator.TryValidateAndCanonicalize(endpoint, out _, out var canonicalUrl, allowLanHttp))
        {
            throw new ArgumentException(
                "Endpoint must be a valid loopback HTTP URL or explicit RFC1918 IP HTTPS URL with exact '/mcp' path and no userinfo, query, or fragment.",
                nameof(endpoint));
        }

        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer, WriterOptions))
        {
            writer.WriteStartObject();
            writer.WriteStartObject("mcpServers");
            writer.WriteStartObject(ServerKey);
            writer.WriteString("type", workBuddy ? WorkBuddyTransportType : GenericTransportType);
            writer.WriteString("url", canonicalUrl);
            writer.WriteStartObject("headers");
            writer.WriteString("Authorization", AuthorizationPlaceholder);
            writer.WriteString("Accept", AcceptHeaderValue);
            writer.WriteEndObject();
            writer.WriteEndObject();
            writer.WriteEndObject();
            writer.WriteEndObject();
        }

        return Encoding.UTF8.GetString(buffer.ToArray());
    }
}
