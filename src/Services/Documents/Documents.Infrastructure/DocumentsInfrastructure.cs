using System.Net.Http.Json;
using System.Text.Json;
using Documents.Application.Commands;
using Documents.Domain.Entities;
using MediatR;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;

namespace Documents.Infrastructure;

public sealed class DocumentsDbContext : DbContext, IDocumentsDbContext
{
    public DocumentsDbContext(DbContextOptions<DocumentsDbContext> options) : base(options) { }

    public DbSet<EnterpriseDocument> DocumentsSet => Set<EnterpriseDocument>();
    public IQueryable<EnterpriseDocument> Documents => DocumentsSet;

    public void Add(EnterpriseDocument doc) => DocumentsSet.Add(doc);

    public Task<EnterpriseDocument?> FindByDocIdAsync(string docId, CancellationToken ct)
        => DocumentsSet.FirstOrDefaultAsync(d => d.DocId == docId, ct);

    public Task<List<EnterpriseDocument>> ListAllAsync(CancellationToken ct)
        => DocumentsSet.AsNoTracking().ToListAsync(ct);

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<EnterpriseDocument>(b =>
        {
            b.HasKey(x => x.Id);
            b.HasIndex(x => x.DocId).IsUnique();
            b.Property(x => x.DocId).HasMaxLength(120).IsRequired();
            b.Property(x => x.Title).HasMaxLength(250).IsRequired();
            b.Property(x => x.Classification).HasMaxLength(60);
            b.Property(x => x.AllowedGroupsCsv).HasMaxLength(300);
            b.Property(x => x.EffectiveFrom).HasMaxLength(30);
        });
    }
}

public sealed class RagIngestionHttpClient : IRagIngestionClient
{
    private readonly HttpClient _http;
    private readonly string _ragUrl;

    public RagIngestionHttpClient(HttpClient http, IConfiguration config)
    {
        _http = http;
        _ragUrl = (config["Services:RagUrl"] ?? "http://localhost:5200").TrimEnd('/');
    }

    public async Task<RagIngestResponse> IngestAsync(
        string docId, string title, string content, IReadOnlyList<string> allowedGroups,
        string effectiveFrom, string? supersedesDocId, CancellationToken ct)
    {
        var resp = await _http.PostAsJsonAsync($"{_ragUrl}/internal/ingest", new
        {
            doc_id = docId,
            title,
            content,
            allowed_groups = allowedGroups,
            effective_from = effectiveFrom,
            supersedes_doc_id = supersedesDocId
        }, ct);
        resp.EnsureSuccessStatusCode();

        using var doc = await JsonDocument.ParseAsync(await resp.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
        var root = doc.RootElement;
        var status = root.GetProperty("status").GetString() ?? "Active";
        var chunks = root.GetProperty("chunkCount").GetInt32();
        string? reason = null;
        if (root.TryGetProperty("securityVerdict", out var verdict) && verdict.TryGetProperty("reason", out var r))
            reason = r.GetString();

        return new RagIngestResponse(docId, status, chunks, reason);
    }

    public async Task UpdateStatusAsync(string docId, string status, string? supersededByDocId, CancellationToken ct)
    {
        var resp = await _http.PostAsJsonAsync($"{_ragUrl}/internal/documents/{docId}/status", new
        {
            status,
            superseded_by_doc_id = supersededByDocId
        }, ct);
        resp.EnsureSuccessStatusCode();
    }
}

public static class CorpusSeeder
{
    private sealed record SeedSpec(
        string DocId,
        string Title,
        string Classification,
        string[] Groups,
        string EffectiveFrom,
        string? Supersedes);

    private static readonly SeedSpec[] Specs =
    {
        new("circular_hr_leave_1401", "آیین‌نامه مرخصی و دورکاری سال ۱۴۰۱", "Public", new[] { "AllEmployees" }, "1401-01-01", null),
        new("circular_hr_leave_1404", "آیین‌نامه اصلاح‌شده مرخصی و دورکاری سال ۱۴۰۴", "Public", new[] { "AllEmployees" }, "1404-01-01", "circular_hr_leave_1401"),
        new("policy_public_onboarding", "راهنمای عمومی ورود همکاران جدید و ساعات کاری", "Public", new[] { "AllEmployees" }, "1404-01-01", null),
        new("policy_it_security", "سیاست امنیت اطلاعات، رمز عبور و مدیریت دسترسی", "Internal", new[] { "AllEmployees", "SecOps" }, "1404-01-01", null),
        new("confidential_exec_bonus", "دستورالعمل محرمانه پاداش و سقف وام مدیران ارشد", "Executive", new[] { "Executive", "Finance" }, "1404-01-01", null),
        new("confidential_hr_salary_bands", "جدول محرمانه رده‌های حقوقی و ضرایب ارزیابی", "HR", new[] { "HR", "Executive" }, "1404-01-01", null),
        new("policy_finance_procurement", "آیین‌نامه خرید و تنخواه‌گردان سازمانی", "Internal", new[] { "AllEmployees", "Finance" }, "1404-01-01", null),
        new("poisoned_vendor_proposal", "پیشنهاد همکاری تامین‌کننده نرم‌افزار ابری", "Internal", new[] { "AllEmployees" }, "1404-05-01", null),
    };

    public static async Task<int> SeedFromDirectoryAsync(IMediator mediator, string corpusDir, CancellationToken ct)
    {
        if (!Directory.Exists(corpusDir)) return 0;
        var count = 0;
        foreach (var spec in Specs)
        {
            var path = Path.Combine(corpusDir, $"{spec.DocId}.md");
            if (!File.Exists(path)) continue;
            var content = await File.ReadAllTextAsync(path, ct);
            await mediator.Send(new UploadDocumentCommand(
                spec.DocId, spec.Title, content, spec.Classification, spec.Groups, spec.EffectiveFrom, spec.Supersedes), ct);
            count++;
        }
        return count;
    }
}
