using Documents.Application.Commands;
using Documents.Infrastructure;
using MediatR;
using Microsoft.EntityFrameworkCore;
using Microsoft.OpenApi.Models;
using MizanGuard.Observability;

var builder = WebApplication.CreateBuilder(args);
builder.AddMizanGuardObservability("DocumentService");

var dbProvider = builder.Configuration["DatabaseProvider"] ?? "Sqlite";
var connString = builder.Configuration.GetConnectionString("DocumentsDb");

builder.Services.AddDbContext<DocumentsDbContext>(options =>
{
    if (string.Equals(dbProvider, "PostgreSQL", StringComparison.OrdinalIgnoreCase))
        options.UseNpgsql(connString ?? "Host=localhost;Database=mizanguard_docs;Username=postgres;Password=postgres");
    else
        options.UseSqlite(connString ?? "Data Source=mizanguard_docs.db");
});

builder.Services.AddScoped<IDocumentsDbContext>(sp => sp.GetRequiredService<DocumentsDbContext>());
builder.Services.AddHttpClient<IRagIngestionClient, RagIngestionHttpClient>();
builder.Services.AddMediatR(cfg => cfg.RegisterServicesFromAssemblyContaining<UploadDocumentCommand>());

builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(options =>
{
    options.SwaggerDoc("v1", new OpenApiInfo
    {
        Title = "MizanGuard DocumentService API",
        Version = "v1",
        Description = "Document listing, registration, PDF upload and deprecation. " +
                      "Identity arrives from the gateway as X-Ad-Groups and X-User-Roles headers; " +
                      "write endpoints require the Admin, SecOps, HRSpecialist or FinanceManager role."
    });
    // Service-to-service endpoints are not part of the public API surface.
    options.DocInclusionPredicate((_, api) =>
        !(api.RelativePath?.StartsWith("internal/", StringComparison.OrdinalIgnoreCase) ?? false));
});

var app = builder.Build();
app.UseMizanGuardCorrelation();
app.UseSwagger();
app.UseSwaggerUI(options =>
    options.SwaggerEndpoint("/swagger/v1/swagger.json", "MizanGuard DocumentService API v1"));

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<DocumentsDbContext>();
    await db.Database.EnsureCreatedAsync();
}

static string[] ParseHeader(HttpRequest req, string name, string fallback = "")
{
    var val = req.Headers[name].FirstOrDefault();
    if (string.IsNullOrWhiteSpace(val)) return string.IsNullOrEmpty(fallback) ? Array.Empty<string>() : new[] { fallback };
    return val.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}

static bool CanManageDocuments(HttpRequest req)
{
    var roles = ParseHeader(req, "X-User-Roles");
    return roles.Any(r =>
        r.Equals("Admin", StringComparison.OrdinalIgnoreCase) ||
        r.Equals("SecOps", StringComparison.OrdinalIgnoreCase) ||
        r.Equals("HRSpecialist", StringComparison.OrdinalIgnoreCase) ||
        r.Equals("FinanceManager", StringComparison.OrdinalIgnoreCase));
}

app.MapGet("/health", () => Results.Ok(new
{
    status = "healthy",
    service = "DocumentService",
    databaseProvider = dbProvider
}));

app.MapGet("/api/docs", async (HttpRequest req, IMediator mediator, CancellationToken ct) =>
{
    var groups = ParseHeader(req, "X-Ad-Groups", "AllEmployees");
    var roles = ParseHeader(req, "X-User-Roles");
    var isAuditor = roles.Any(r => r.Equals("Admin", StringComparison.OrdinalIgnoreCase) || r.Equals("SecOps", StringComparison.OrdinalIgnoreCase));
    var list = await mediator.Send(new ListDocumentsQuery(groups, isAuditor), ct);
    return Results.Ok(list);
});

app.MapPost("/api/docs", async (HttpRequest req, UploadDocumentCommand cmd, IMediator mediator, CancellationToken ct) =>
{
    if (!CanManageDocuments(req))
    {
        return Results.Json(new
        {
            error = "InsufficientRole",
            message = "ثبت یا تغییر بخشنامه نیازمند نقش Admin، SecOps، HRSpecialist یا FinanceManager است."
        }, statusCode: StatusCodes.Status403Forbidden);
    }

    var dto = await mediator.Send(cmd, ct);
    return Results.Created($"/api/docs/{dto.DocId}", dto);
});

app.MapPost("/api/docs/upload-pdf", async (HttpRequest req, IHttpClientFactory factory, IConfiguration config, IMediator mediator, CancellationToken ct) =>
{
    if (!CanManageDocuments(req))
    {
        return Results.Json(new
        {
            error = "InsufficientRole",
            message = "آپلود فایل PDF نیازمند نقش مدیریتی یا امنیتی است."
        }, statusCode: StatusCodes.Status403Forbidden);
    }

    var form = await req.ReadFormAsync(ct);
    var file = form.Files.GetFile("file");
    if (file is null || file.Length == 0 || !file.FileName.EndsWith(".pdf", StringComparison.OrdinalIgnoreCase))
        return Results.BadRequest(new { error = "InvalidPdf", message = "لطفاً یک فایل PDF معتبر ارسال کنید." });

    var docId = form["docId"].FirstOrDefault()?.Trim();
    var title = form["title"].FirstOrDefault()?.Trim();
    if (string.IsNullOrWhiteSpace(docId) || string.IsNullOrWhiteSpace(title))
        return Results.BadRequest(new { error = "MissingFields", message = "شناسه و عنوان سند الزامی است." });

    var allowedGroups = (form["allowedGroups"].FirstOrDefault() ?? "AllEmployees")
        .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    var effectiveFrom = form["effectiveFrom"].FirstOrDefault() ?? "1404-06-01";
    var supersedes = form["supersedesDocumentId"].FirstOrDefault();

    var ragUrl = (config["Services:RagUrl"] ?? "http://127.0.0.1:5200").TrimEnd('/');
    using var client = factory.CreateClient();
    using var content = new MultipartFormDataContent();
    await using var stream = file.OpenReadStream();
    using var fileContent = new StreamContent(stream);
    fileContent.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/pdf");
    content.Add(fileContent, "file", file.FileName);
    content.Add(new StringContent(docId), "doc_id");
    content.Add(new StringContent(title), "title");
    content.Add(new StringContent(string.Join(",", allowedGroups)), "allowed_groups");
    content.Add(new StringContent(effectiveFrom), "effective_from");
    if (!string.IsNullOrWhiteSpace(supersedes))
        content.Add(new StringContent(supersedes), "supersedes_doc_id");

    var resp = await client.PostAsync($"{ragUrl}/internal/ingest-pdf", content, ct);
    if (!resp.IsSuccessStatusCode)
        return Results.BadRequest(new { error = "PdfExtractFailed", message = "استخراج متن از فایل PDF ناموفق بود." });

    var json = await resp.Content.ReadFromJsonAsync<System.Text.Json.JsonElement>(cancellationToken: ct);
    var status = json.GetProperty("status").GetString() ?? "Active";
    var chunkCount = json.GetProperty("chunkCount").GetInt32();
    string? reason = null;
    if (json.TryGetProperty("securityVerdict", out var v) && v.TryGetProperty("reason", out var r))
        reason = r.GetString();

    var db = req.HttpContext.RequestServices.GetRequiredService<DocumentsDbContext>();
    var existing = await db.FindByDocIdAsync(docId, ct);
    var parsedStatus = string.Equals(status, "Quarantined", StringComparison.OrdinalIgnoreCase)
        ? Documents.Domain.Entities.DocumentStatus.Quarantined
        : Documents.Domain.Entities.DocumentStatus.Active;

    if (existing is null)
    {
        existing = new Documents.Domain.Entities.EnterpriseDocument { DocId = docId };
        db.Add(existing);
    }
    existing.Title = title;
    existing.Classification = "Internal";
    existing.AllowedGroupsCsv = string.Join(",", allowedGroups);
    existing.Status = parsedStatus;
    existing.EffectiveFrom = effectiveFrom;
    existing.ChunkCount = chunkCount;
    existing.QuarantineReason = parsedStatus == Documents.Domain.Entities.DocumentStatus.Quarantined ? reason : null;
    await db.SaveChangesAsync(ct);

    return Results.Created($"/api/docs/{docId}", new
    {
        docId,
        title,
        status = parsedStatus.ToString(),
        chunkCount,
        quarantineReason = existing.QuarantineReason
    });
});

app.MapPost("/api/docs/{docId}/deprecate", async (string docId, HttpRequest req, IMediator mediator, CancellationToken ct) =>
{
    if (!CanManageDocuments(req))
        return Results.StatusCode(StatusCodes.Status403Forbidden);

    var updated = await mediator.Send(new DeprecateDocumentCommand(docId), ct);
    return updated is null ? Results.NotFound() : Results.Ok(updated);
});

app.MapPost("/internal/docs/seed-corpus", async (IMediator mediator, IConfiguration config, CancellationToken ct) =>
{
    var corpusDir = config["CorpusDir"] ??
        Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../../../eval/datasets/persian_corpus"));
    if (!Directory.Exists(corpusDir))
    {
        corpusDir = Path.GetFullPath(Path.Combine(Directory.GetCurrentDirectory(), "eval/datasets/persian_corpus"));
    }
    var count = await CorpusSeeder.SeedFromDirectoryAsync(mediator, corpusDir, ct);
    return Results.Ok(new { seeded = count, corpusDir });
});

app.Run();
