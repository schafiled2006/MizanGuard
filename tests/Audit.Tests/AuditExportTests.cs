using System.Text.Json;
using Audit.API;

namespace Audit.Tests;

public sealed class AuditExportTests
{
    private static AuditEvent Sample() => new()
    {
        Id = "evt1",
        EventType = "GuardrailBlocked",
        CorrelationId = "corr-1",
        UserId = "u1",
        UserGroups = new[] { "SecOps", "Auditors" },
        Action = "rag:query",
        Outcome = "Blocked",
        RiskScore = 0.96,
        LatencyMs = 0.4,
        Details = new Dictionary<string, object> { ["reason"] = "injection, \"quoted\"\nsecond line" },
        TimestampUtc = new DateTime(2027, 1, 1, 12, 0, 0, DateTimeKind.Utc)
    };

    [Fact]
    public void ToCsv_StartsWithBomAndHeader()
    {
        var csv = AuditExport.ToCsv(new[] { Sample() });
        Assert.StartsWith("\uFEFFId,TimestampUtc,EventType", csv);
    }

    [Fact]
    public void ToCsv_FlattensGroupsAndDetailsAndEscapesSpecialCharacters()
    {
        var csv = AuditExport.ToCsv(new[] { Sample() });
        Assert.Contains("SecOps;Auditors", csv);
        // Details JSON contains a comma, quotes and a newline, so the whole
        // cell must be quoted with inner quotes doubled.
        Assert.Contains("\"{\"\"reason\"\":\"\"injection, \\u0022quoted\\u0022\\nsecond line\"\"}\"", csv);
        Assert.Contains(",0.96,0.4,", csv);
    }

    [Fact]
    public void ToCsv_NeutralizesFormulaInjection()
    {
        var evt = Sample();
        evt.Action = "=HYPERLINK(\"http://example.invalid\")";
        evt.Outcome = "@SUM(1+1)";
        var csv = AuditExport.ToCsv(new[] { evt });
        Assert.Contains("'=HYPERLINK", csv);
        Assert.Contains("'@SUM(1+1)", csv);
    }

    [Fact]
    public void ToJson_RoundTripsEvents()
    {
        var json = AuditExport.ToJson(new[] { Sample() });
        using var doc = JsonDocument.Parse(json);
        var first = doc.RootElement[0];
        Assert.Equal("GuardrailBlocked", first.GetProperty("eventType").GetString());
        Assert.Equal("SecOps", first.GetProperty("userGroups")[0].GetString());
    }

    [Theory]
    [InlineData("Admin", true)]
    [InlineData("SecOps", true)]
    [InlineData("Intern,SecOps", true)]
    [InlineData(" admin ", true)]
    [InlineData("Intern", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void IsAuditor_OnlyAdminAndSecOps(string? rolesHeader, bool expected) =>
        Assert.Equal(expected, AuditExport.IsAuditor(rolesHeader));

    [Fact]
    public async Task ExportAsync_UsesExportCapNotListCap()
    {
        var tempFile = Path.Combine(Path.GetTempPath(), $"mizanguard_audit_{Guid.NewGuid():N}.ndjson");
        try
        {
            var repo = new JsonFileAuditRepository(tempFile);
            for (var i = 0; i < 205; i++)
            {
                await repo.AppendAsync(new AuditEvent
                {
                    EventType = "GuardrailBlocked", CorrelationId = $"c{i}", UserId = "u1",
                    Action = "rag:query", Outcome = "Blocked",
                    TimestampUtc = new DateTime(2027, 1, 1, 12, 0, 0, DateTimeKind.Utc).AddSeconds(i)
                }, CancellationToken.None);
            }

            var listed = await repo.ListAsync(null, 1000, CancellationToken.None);
            Assert.Equal(200, listed.Count);

            var exported = await repo.ExportAsync(null, 1000, CancellationToken.None);
            Assert.Equal(205, exported.Count);
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }
}
