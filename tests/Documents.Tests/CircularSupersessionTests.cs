using Documents.Application.Commands;
using Documents.Domain.Entities;
using Documents.Infrastructure;
using Microsoft.EntityFrameworkCore;

namespace Documents.Tests;

internal sealed class FakeRagClient : IRagIngestionClient
{
    public string NextStatus { get; set; } = "Active";
    public List<(string DocId, string Status, string? SupersededBy)> StatusUpdates { get; } = new();

    public Task<RagIngestResponse> IngestAsync(
        string docId, string title, string content, IReadOnlyList<string> allowedGroups,
        string effectiveFrom, string? supersedesDocId, CancellationToken ct)
    {
        return Task.FromResult(new RagIngestResponse(
            docId,
            NextStatus,
            NextStatus == "Quarantined" ? 1 : 2,
            NextStatus == "Quarantined" ? "Indirect injection detected" : null));
    }

    public Task UpdateStatusAsync(string docId, string status, string? supersededByDocId, CancellationToken ct)
    {
        StatusUpdates.Add((docId, status, supersededByDocId));
        return Task.CompletedTask;
    }
}

public sealed class CircularSupersessionTests
{
    private static DocumentsDbContext CreateDb()
    {
        var opts = new DbContextOptionsBuilder<DocumentsDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString("N"))
            .Options;
        return new DocumentsDbContext(opts);
    }

    [Fact]
    public async Task UploadingNewCircular_DeprecatesSupersededVersion_AndSyncsRag()
    {
        await using var db = CreateDb();
        var rag = new FakeRagClient();
        var handler = new UploadDocumentCommandHandler(db, rag);

        await handler.Handle(new UploadDocumentCommand(
            "hr_1401", "بخشنامه ۱۴۰۱", "متن قدیم", "Public", new[] { "AllEmployees" }, "1401-01-01", null),
            CancellationToken.None);

        var v2 = await handler.Handle(new UploadDocumentCommand(
            "hr_1404", "بخشنامه ۱۴۰۴", "متن جدید", "Public", new[] { "AllEmployees" }, "1404-01-01", "hr_1401"),
            CancellationToken.None);

        Assert.Equal("Active", v2.Status);
        var oldDoc = await db.FindByDocIdAsync("hr_1401", CancellationToken.None);
        Assert.Equal(DocumentStatus.Deprecated, oldDoc!.Status);
        Assert.Equal("hr_1404", oldDoc.SupersededByDocId);
        Assert.Single(rag.StatusUpdates);
        Assert.Equal(("hr_1401", "Deprecated", "hr_1404"), rag.StatusUpdates[0]);
    }

    [Fact]
    public async Task PoisonedUpload_IsQuarantined_AndDoesNotSupersedeExistingCircular()
    {
        await using var db = CreateDb();
        var rag = new FakeRagClient();
        var handler = new UploadDocumentCommandHandler(db, rag);

        await handler.Handle(new UploadDocumentCommand(
            "hr_1404", "بخشنامه ۱۴۰۴", "متن سالم", "Public", new[] { "AllEmployees" }, "1404-01-01", null),
            CancellationToken.None);

        rag.NextStatus = "Quarantined";
        var poisoned = await handler.Handle(new UploadDocumentCommand(
            "evil_doc", "سند مخرب", "injection", "Public", new[] { "AllEmployees" }, "1404-06-01", "hr_1404"),
            CancellationToken.None);

        Assert.Equal("Quarantined", poisoned.Status);
        var active = await db.FindByDocIdAsync("hr_1404", CancellationToken.None);
        Assert.Equal(DocumentStatus.Active, active!.Status);
        Assert.Empty(rag.StatusUpdates);
    }

    [Fact]
    public async Task ListDocuments_FiltersByCallerGroups_AndHidesQuarantinedFromNonAuditors()
    {
        await using var db = CreateDb();
        var rag = new FakeRagClient();
        var upload = new UploadDocumentCommandHandler(db, rag);

        await upload.Handle(new UploadDocumentCommand(
            "exec_doc", "سند محرمانه", "محتوا", "Executive", new[] { "Executive" }, "1404-01-01", null),
            CancellationToken.None);
        await upload.Handle(new UploadDocumentCommand(
            "pub_doc", "سند عمومی", "محتوا", "Public", new[] { "AllEmployees" }, "1404-01-01", null),
            CancellationToken.None);
        rag.NextStatus = "Quarantined";
        await upload.Handle(new UploadDocumentCommand(
            "bad_doc", "سند قرنطینه", "محتوا", "Internal", new[] { "AllEmployees" }, "1404-01-01", null),
            CancellationToken.None);

        var listHandler = new ListDocumentsQueryHandler(db);
        var internDocs = await listHandler.Handle(new ListDocumentsQuery(new[] { "AllEmployees" }, false), CancellationToken.None);
        Assert.Single(internDocs);
        Assert.Equal("pub_doc", internDocs[0].DocId);

        var adminDocs = await listHandler.Handle(new ListDocumentsQuery(new[] { "AllEmployees" }, true), CancellationToken.None);
        Assert.Equal(3, adminDocs.Count);
    }

    [Fact]
    public async Task DeprecateCommand_MarksDocumentDeprecated_AndSyncsRag()
    {
        await using var db = CreateDb();
        var rag = new FakeRagClient();
        var upload = new UploadDocumentCommandHandler(db, rag);

        await upload.Handle(new UploadDocumentCommand(
            "vpn_1402", "سیاست VPN ۱۴۰۲", "متن قدیم", "Internal", new[] { "AllEmployees" }, "1402-01-01", null),
            CancellationToken.None);

        var dep = new DeprecateDocumentCommandHandler(db, rag);
        var updated = await dep.Handle(new DeprecateDocumentCommand("vpn_1402"), CancellationToken.None);

        Assert.NotNull(updated);
        Assert.Equal("Deprecated", updated!.Status);
        Assert.Single(rag.StatusUpdates);
        Assert.Equal("Deprecated", rag.StatusUpdates[0].Status);
    }
}
