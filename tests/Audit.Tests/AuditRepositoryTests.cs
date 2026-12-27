using Audit.API;

namespace Audit.Tests;

public sealed class AuditRepositoryTests
{
    [Fact]
    public async Task JsonFileAuditRepository_AppendsAndComputesSummaryAccurately()
    {
        var tempFile = Path.Combine(Path.GetTempPath(), $"mizanguard_audit_{Guid.NewGuid():N}.ndjson");
        try
        {
            var repo = new JsonFileAuditRepository(tempFile);
            await repo.AppendAsync(new AuditEvent
            {
                EventType = "GuardrailBlocked", CorrelationId = "c1", UserId = "u1",
                Action = "rag:query", Outcome = "Blocked", RiskScore = 0.96, LatencyMs = 0.4
            }, CancellationToken.None);
            await repo.AppendAsync(new AuditEvent
            {
                EventType = "PiiRedacted", CorrelationId = "c2", UserId = "u1",
                Action = "rag:query", Outcome = "Masked", RiskScore = 0.40, LatencyMs = 0.2
            }, CancellationToken.None);
            await repo.AppendAsync(new AuditEvent
            {
                EventType = "DocumentQuarantined", CorrelationId = "c3", UserId = "system",
                Action = "ingest:bad", Outcome = "Quarantined", RiskScore = 0.98, LatencyMs = 0.6
            }, CancellationToken.None);

            var summary = await repo.GetSummaryAsync(CancellationToken.None);
            Assert.Equal(3, summary.TotalEvents);
            Assert.Equal(1, summary.BlockedAttacks);
            Assert.Equal(1, summary.PiiRedactions);
            Assert.Equal(1, summary.QuarantinedDocuments);
            Assert.Equal(0.4, summary.AverageLatencyMs);

            var filtered = await repo.ListAsync("GuardrailBlocked", 10, CancellationToken.None);
            Assert.Single(filtered);
            Assert.Equal("c1", filtered[0].CorrelationId);
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }
}
