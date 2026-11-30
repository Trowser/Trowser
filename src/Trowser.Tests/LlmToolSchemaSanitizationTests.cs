using System.IO;
using System.Text.Json;
using Trowser.Api;
using Trowser.Chat;
using Xunit;

namespace Trowser.Tests;

public class LlmToolSchemaSanitizationTests
{
    private static readonly string[] ProviderForbiddenRootKeys =
        ["anyOf", "allOf", "oneOf", "not", "enum", "const"];

    public static TheoryData<InteractionMode> AllModes()
    {
        var data = new TheoryData<InteractionMode>();
        foreach (var mode in Enum.GetValues<InteractionMode>())
            data.Add(mode);
        return data;
    }

    private static LlmToolExecutor ExecutorFor(InteractionMode mode) =>
        new(new McpHandler(null!, Path.GetTempPath()) { Mode = mode });

    private static List<string> RootSchemaProblems(IEnumerable<(string Name, JsonElement Schema)> tools)
    {
        var problems = new List<string>();
        foreach (var (name, schema) in tools)
        {
            if (!schema.TryGetProperty("type", out var type) || type.GetString() != "object")
                problems.Add($"{name}: root type is not object");
            foreach (var key in ProviderForbiddenRootKeys)
            {
                if (schema.TryGetProperty(key, out _))
                    problems.Add($"{name}: root has {key}");
            }
        }
        return problems;
    }

    [Theory]
    [MemberData(nameof(AllModes))]
    public void Anthropic_export_of_real_catalog_has_provider_safe_root(InteractionMode mode)
    {
        using var doc = JsonDocument.Parse(JsonSerializer.Serialize(ExecutorFor(mode).GetAnthropicToolDefinitions()));
        var tools = doc.RootElement.EnumerateArray()
            .Select(t => (t.GetProperty("name").GetString()!, t.GetProperty("input_schema")))
            .ToList();

        Assert.NotEmpty(tools);
        var problems = RootSchemaProblems(tools);
        Assert.True(problems.Count == 0, string.Join("; ", problems));
    }

    [Theory]
    [MemberData(nameof(AllModes))]
    public void OpenAi_export_of_real_catalog_has_provider_safe_root(InteractionMode mode)
    {
        var executor = ExecutorFor(mode);
        foreach (var exported in new[] { executor.GetOpenAiToolDefinitions(), executor.GetCopilotOpenAiToolDefinitions() })
        {
            using var doc = JsonDocument.Parse(JsonSerializer.Serialize(exported));
            var tools = doc.RootElement.EnumerateArray()
                .Select(t => t.GetProperty("function"))
                .Select(f => (f.GetProperty("name").GetString()!, f.GetProperty("parameters")))
                .ToList();

            Assert.NotEmpty(tools);
            var problems = RootSchemaProblems(tools);
            Assert.True(problems.Count == 0, string.Join("; ", problems));
        }
    }

    [Fact]
    public void Strips_top_level_anyOf_from_element_style_schema()
    {
        const string json = """
            {
              "type": "object",
              "properties": {
                "ref": { "type": "integer", "description": "ref" },
                "selector": { "type": "string" }
              },
              "anyOf": [
                { "required": ["ref"] },
                { "required": ["selector"] }
              ]
            }
            """;

        using var doc = JsonDocument.Parse(json);
        var result = Assert.IsType<Dictionary<string, object?>>(
            LlmToolExecutor.SanitizeLlmProviderJsonSchema(doc.RootElement));

        Assert.Equal("object", result["type"]);
        Assert.DoesNotContain("anyOf", result.Keys);
        Assert.True(result.ContainsKey("properties"));
    }

    [Fact]
    public void Strips_top_level_allOf_from_browser_type_style_schema()
    {
        const string json = """
            {
              "type": "object",
              "properties": { "value": { "type": "string" } },
              "allOf": [
                { "anyOf": [ { "required": ["ref"] } ] },
                { "anyOf": [ { "required": ["value"] } ] }
              ]
            }
            """;

        using var doc = JsonDocument.Parse(json);
        var result = Assert.IsType<Dictionary<string, object?>>(
            LlmToolExecutor.SanitizeLlmProviderJsonSchema(doc.RootElement));

        Assert.DoesNotContain("anyOf", result.Keys);
        Assert.DoesNotContain("allOf", result.Keys);
    }

    [Fact]
    public void Preserves_enum_on_nested_properties()
    {
        const string json = """
            {
              "type": "object",
              "properties": {
                "button": { "type": "string", "enum": ["left", "right"] }
              }
            }
            """;

        using var doc = JsonDocument.Parse(json);
        var result = Assert.IsType<Dictionary<string, object?>>(
            LlmToolExecutor.SanitizeLlmProviderJsonSchema(doc.RootElement));
        var props = Assert.IsType<Dictionary<string, object?>>(result["properties"]);
        var button = Assert.IsType<Dictionary<string, object?>>(props["button"]);
        Assert.Equal(new object[] { "left", "right" }, button["enum"]);
    }

    [Fact]
    public void Strips_enum_and_const_at_parameters_root_only()
    {
        const string json = """
            {
              "type": "object",
              "enum": ["unexpected"],
              "const": "bad",
              "properties": { "x": { "type": "string" } }
            }
            """;

        using var doc = JsonDocument.Parse(json);
        var result = Assert.IsType<Dictionary<string, object?>>(
            LlmToolExecutor.SanitizeLlmProviderJsonSchema(doc.RootElement));

        Assert.DoesNotContain("enum", result.Keys);
        Assert.DoesNotContain("const", result.Keys);
    }
}