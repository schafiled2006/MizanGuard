using System.Text;
using Audit.API;
using Microsoft.OpenApi.Models;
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

builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(options =>
{
    options.SwaggerDoc("v1", new OpenApiInfo
    {
        Title = "MizanGuard AuditService API",
        Version = "v1",
        Description = "Audit summary, event listing and CSV/JSON export. Identity arrives from the gateway as the " +
                      "X-User-Roles header; the event list and exports require the Admin or SecOps role."
    });
    // Service-to-service endpoints are not part of the public API surface.
    options.DocInclusionPredicate((_, api) =>
        !(api.RelativePath?.StartsWith("internal/", StringComparison.OrdinalIgnoreCase) ?? false));
});

var app = builder.Build();
app.UseMizanGuardCorrelation();
app.UseSwagger();
app.UseSwaggerUI(options =>
    options.SwaggerEndpoint("/swagger/v1/swagger.json", "MizanGuard AuditService API v1"));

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
    if (!AuditExport.IsAuditor(req.Headers["X-User-Roles"].FirstOrDefault()))
        return Results.StatusCode(StatusCodes.Status403Forbidden);

    var events = await repo.ListAsync(eventType, limit ?? 50, ct);
    return Results.Ok(events);
});

app.MapGet("/api/audit/export.csv", async (HttpRequest req, string? eventType, int? limit, IAuditRepository repo, CancellationToken ct) =>
{
    if (!AuditExport.IsAuditor(req.Headers["X-User-Roles"].FirstOrDefault()))
        return Results.StatusCode(StatusCodes.Status403Forbidden);

    var events = await repo.ExportAsync(eventType, limit ?? AuditExport.MaxExportEvents, ct);
    var fileName = $"audit-export-{DateTime.UtcNow:yyyyMMdd-HHmmss}.csv";
    return Results.File(Encoding.UTF8.GetBytes(AuditExport.ToCsv(events)), "text/csv; charset=utf-8", fileName);
});

app.MapGet("/api/audit/export.json", async (HttpRequest req, string? eventType, int? limit, IAuditRepository repo, CancellationToken ct) =>
{
    if (!AuditExport.IsAuditor(req.Headers["X-User-Roles"].FirstOrDefault()))
        return Results.StatusCode(StatusCodes.Status403Forbidden);

    var events = await repo.ExportAsync(eventType, limit ?? AuditExport.MaxExportEvents, ct);
    var fileName = $"audit-export-{DateTime.UtcNow:yyyyMMdd-HHmmss}.json";
    return Results.File(Encoding.UTF8.GetBytes(AuditExport.ToJson(events)), "application/json; charset=utf-8", fileName);
});

app.Run();
