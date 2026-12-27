using Audit.API;
using MizanGuard.Observability;

var builder = WebApplication.CreateBuilder(args);
builder.AddMizanGuardObservability("AuditService");

var auditProvider = builder.Configuration["AuditProvider"] ?? "File";
if (string.Equals(auditProvider, "MongoDb", StringComparison.OrdinalIgnoreCase))
{
    builder.Services.AddSingleton<IAuditRepository, MongoAuditRepository>();
}
else
{
    var path = builder.Configuration["AuditFilePath"] ?? Path.Combine(AppContext.BaseDirectory, "data", "audit_events.ndjson");
    builder.Services.AddSingleton<IAuditRepository>(_ => new JsonFileAuditRepository(path));
}

var app = builder.Build();
app.UseMizanGuardCorrelation();

app.MapGet("/health", () => Results.Ok(new
{
    status = "healthy",
    service = "AuditService",
    provider = auditProvider
}));

app.MapPost("/internal/audit", async (AuditEvent evt, IAuditRepository repo, CancellationToken ct) =>
{
    await repo.AppendAsync(evt, ct);
    return Results.Accepted($"/api/audit/events/{evt.Id}", new { id = evt.Id });
});

app.MapGet("/api/audit/summary", async (IAuditRepository repo, CancellationToken ct) =>
    Results.Ok(await repo.GetSummaryAsync(ct)));

app.MapGet("/api/audit/events", async (HttpRequest req, string? eventType, int? limit, IAuditRepository repo, CancellationToken ct) =>
{
    var rolesHeader = req.Headers["X-User-Roles"].FirstOrDefault() ?? string.Empty;
    var roles = rolesHeader.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    var isAuditor = roles.Any(r => r.Equals("Admin", StringComparison.OrdinalIgnoreCase) || r.Equals("SecOps", StringComparison.OrdinalIgnoreCase));
    if (!isAuditor)
        return Results.StatusCode(StatusCodes.Status403Forbidden);

    var events = await repo.ListAsync(eventType, limit ?? 50, ct);
    return Results.Ok(events);
});

app.Run();
