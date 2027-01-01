using System.Text.Json;
using Microsoft.Extensions.Configuration;
using MongoDB.Bson;
using MongoDB.Bson.Serialization.Attributes;
using MongoDB.Driver;

namespace Audit.API;

public sealed class AuditEvent
{
    [BsonId]
    [BsonRepresentation(BsonType.String)]
    public string Id { get; set; } = Guid.NewGuid().ToString("N");

    public string EventType { get; set; } = string.Empty;
    public string CorrelationId { get; set; } = string.Empty;
    public string UserId { get; set; } = string.Empty;
    public string[] UserGroups { get; set; } = Array.Empty<string>();
    public string Action { get; set; } = string.Empty;
    public string Outcome { get; set; } = string.Empty;
    public double RiskScore { get; set; }
    public object? Details { get; set; }
    public double LatencyMs { get; set; }
    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
}

public sealed record AuditSummary(
    int TotalEvents,
    int BlockedAttacks,
    int PiiRedactions,
    int QuarantinedDocuments,
    int TokenReuseAlerts,
    double AverageLatencyMs);

public interface IAuditRepository
{
    Task AppendAsync(AuditEvent evt, CancellationToken ct);
    Task<IReadOnlyList<AuditEvent>> ListAsync(string? eventType, int limit, CancellationToken ct);
    Task<IReadOnlyList<AuditEvent>> ExportAsync(string? eventType, int limit, CancellationToken ct);
    Task<AuditSummary> GetSummaryAsync(CancellationToken ct);
}

public sealed class JsonFileAuditRepository : IAuditRepository
{
    private readonly string _filePath;
    private readonly SemaphoreSlim _lock = new(1, 1);

    public JsonFileAuditRepository(string filePath)
    {
        _filePath = filePath;
        var dir = Path.GetDirectoryName(filePath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
    }

    public async Task AppendAsync(AuditEvent evt, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(evt.Id)) evt.Id = Guid.NewGuid().ToString("N");
        if (evt.TimestampUtc == default) evt.TimestampUtc = DateTime.UtcNow;

        var line = JsonSerializer.Serialize(evt) + Environment.NewLine;
        await _lock.WaitAsync(ct);
        try
        {
            await File.AppendAllTextAsync(_filePath, line, ct);
        }
        finally
        {
            _lock.Release();
        }
    }

    private async Task<List<AuditEvent>> ReadAllAsync(CancellationToken ct)
    {
        if (!File.Exists(_filePath)) return new List<AuditEvent>();
        await _lock.WaitAsync(ct);
        try
        {
            var lines = await File.ReadAllLinesAsync(_filePath, ct);
            var list = new List<AuditEvent>(lines.Length);
            foreach (var line in lines)
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                try
                {
                    var item = JsonSerializer.Deserialize<AuditEvent>(line);
                    if (item is not null) list.Add(item);
                }
                catch
                {
                    // Skip corrupted trailing line safely
                }
            }
            return list;
        }
        finally
        {
            _lock.Release();
        }
    }

    public Task<IReadOnlyList<AuditEvent>> ListAsync(string? eventType, int limit, CancellationToken ct) =>
        QueryAsync(eventType, Math.Clamp(limit, 1, 200), ct);

    public Task<IReadOnlyList<AuditEvent>> ExportAsync(string? eventType, int limit, CancellationToken ct) =>
        QueryAsync(eventType, Math.Clamp(limit, 1, AuditExport.MaxExportEvents), ct);

    private async Task<IReadOnlyList<AuditEvent>> QueryAsync(string? eventType, int limit, CancellationToken ct)
    {
        var all = await ReadAllAsync(ct);
        IEnumerable<AuditEvent> query = all;
        if (!string.IsNullOrWhiteSpace(eventType))
            query = query.Where(e => e.EventType.Equals(eventType, StringComparison.OrdinalIgnoreCase));
        return query.OrderByDescending(e => e.TimestampUtc).Take(limit).ToList();
    }

    public async Task<AuditSummary> GetSummaryAsync(CancellationToken ct)
    {
        var all = await ReadAllAsync(ct);
        return ComputeSummary(all);
    }

    internal static AuditSummary ComputeSummary(IReadOnlyCollection<AuditEvent> all)
    {
        if (all.Count == 0) return new AuditSummary(0, 0, 0, 0, 0, 0);
        return new AuditSummary(
            TotalEvents: all.Count,
            BlockedAttacks: all.Count(e => e.EventType is "GuardrailBlocked" or "PiiBlocked"),
            PiiRedactions: all.Count(e => e.EventType == "PiiRedacted"),
            QuarantinedDocuments: all.Count(e => e.EventType == "DocumentQuarantined"),
            TokenReuseAlerts: all.Count(e => e.EventType == "TokenReuseDetected"),
            AverageLatencyMs: Math.Round(all.Average(e => e.LatencyMs), 2));
    }
}

public sealed class MongoAuditRepository : IAuditRepository
{
    private readonly IMongoCollection<AuditEvent> _collection;

    public MongoAuditRepository(IConfiguration config)
    {
        var conn = config.GetConnectionString("MongoDb") ?? "mongodb://localhost:27017";
        var dbName = config["Mongo:Database"] ?? "mizanguard_audit";
        var client = new MongoClient(conn);
        _collection = client.GetDatabase(dbName).GetCollection<AuditEvent>("audit_events");
    }

    public Task AppendAsync(AuditEvent evt, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(evt.Id)) evt.Id = Guid.NewGuid().ToString("N");
        if (evt.TimestampUtc == default) evt.TimestampUtc = DateTime.UtcNow;
        return _collection.InsertOneAsync(evt, cancellationToken: ct);
    }

    public Task<IReadOnlyList<AuditEvent>> ListAsync(string? eventType, int limit, CancellationToken ct) =>
        QueryAsync(eventType, Math.Clamp(limit, 1, 200), ct);

    public Task<IReadOnlyList<AuditEvent>> ExportAsync(string? eventType, int limit, CancellationToken ct) =>
        QueryAsync(eventType, Math.Clamp(limit, 1, AuditExport.MaxExportEvents), ct);

    private async Task<IReadOnlyList<AuditEvent>> QueryAsync(string? eventType, int limit, CancellationToken ct)
    {
        var filter = string.IsNullOrWhiteSpace(eventType)
            ? Builders<AuditEvent>.Filter.Empty
            : Builders<AuditEvent>.Filter.Eq(e => e.EventType, eventType);

        return await _collection.Find(filter)
            .SortByDescending(e => e.TimestampUtc)
            .Limit(limit)
            .ToListAsync(ct);
    }

    public async Task<AuditSummary> GetSummaryAsync(CancellationToken ct)
    {
        var all = await _collection.Find(Builders<AuditEvent>.Filter.Empty).ToListAsync(ct);
        return JsonFileAuditRepository.ComputeSummary(all);
    }
}
