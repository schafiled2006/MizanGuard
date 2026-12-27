using Documents.Domain.Entities;
using MediatR;

namespace Documents.Application.Commands;

public sealed record RagIngestResponse(string DocId, string Status, int ChunkCount, string? Reason);

public interface IDocumentsDbContext
{
    IQueryable<EnterpriseDocument> Documents { get; }
    void Add(EnterpriseDocument doc);
    Task<EnterpriseDocument?> FindByDocIdAsync(string docId, CancellationToken ct);
    Task<List<EnterpriseDocument>> ListAllAsync(CancellationToken ct);
    Task<int> SaveChangesAsync(CancellationToken ct);
}

public interface IRagIngestionClient
{
    Task<RagIngestResponse> IngestAsync(
        string docId,
        string title,
        string content,
        IReadOnlyList<string> allowedGroups,
        string effectiveFrom,
        string? supersedesDocId,
        CancellationToken ct);

    Task UpdateStatusAsync(string docId, string status, string? supersededByDocId, CancellationToken ct);
}

public sealed record DocumentDto(
    Guid Id,
    string DocId,
    string Title,
    string Classification,
    IReadOnlyList<string> AllowedGroups,
    string Status,
    string EffectiveFrom,
    string? SupersedesDocId,
    string? SupersededByDocId,
    int ChunkCount,
    string? QuarantineReason);

public sealed record UploadDocumentCommand(
    string DocId,
    string Title,
    string Content,
    string Classification,
    IReadOnlyList<string> AllowedGroups,
    string EffectiveFrom,
    string? SupersedesDocumentId) : IRequest<DocumentDto>;

public sealed class UploadDocumentCommandHandler : IRequestHandler<UploadDocumentCommand, DocumentDto>
{
    private readonly IDocumentsDbContext _db;
    private readonly IRagIngestionClient _rag;

    public UploadDocumentCommandHandler(IDocumentsDbContext db, IRagIngestionClient rag)
    {
        _db = db;
        _rag = rag;
    }

    public async Task<DocumentDto> Handle(UploadDocumentCommand request, CancellationToken ct)
    {
        var groups = request.AllowedGroups.Where(g => !string.IsNullOrWhiteSpace(g)).Select(g => g.Trim()).Distinct().ToList();
        if (groups.Count == 0) groups.Add("AllEmployees");

        var ingest = await _rag.IngestAsync(
            request.DocId.Trim(),
            request.Title.Trim(),
            request.Content,
            groups,
            request.EffectiveFrom ?? string.Empty,
            string.IsNullOrWhiteSpace(request.SupersedesDocumentId) ? null : request.SupersedesDocumentId.Trim(),
            ct);

        var status = string.Equals(ingest.Status, "Quarantined", StringComparison.OrdinalIgnoreCase)
            ? DocumentStatus.Quarantined
            : DocumentStatus.Active;

        var existing = await _db.FindByDocIdAsync(request.DocId.Trim(), ct);
        if (existing is null)
        {
            existing = new EnterpriseDocument
            {
                DocId = request.DocId.Trim(),
            };
            _db.Add(existing);
        }

        existing.Title = request.Title.Trim();
        existing.Classification = string.IsNullOrWhiteSpace(request.Classification) ? "Internal" : request.Classification.Trim();
        existing.AllowedGroupsCsv = string.Join(",", groups);
        existing.Status = status;
        existing.EffectiveFrom = request.EffectiveFrom ?? string.Empty;
        existing.SupersedesDocId = status == DocumentStatus.Active ? request.SupersedesDocumentId?.Trim() : null;
        existing.ChunkCount = ingest.ChunkCount;
        existing.QuarantineReason = status == DocumentStatus.Quarantined ? ingest.Reason : null;

        // Only supersede an older circular if the new document PASSED indirect-injection inspection!
        if (status == DocumentStatus.Active && !string.IsNullOrWhiteSpace(request.SupersedesDocumentId))
        {
            var oldDoc = await _db.FindByDocIdAsync(request.SupersedesDocumentId.Trim(), ct);
            if (oldDoc is not null)
            {
                oldDoc.Status = DocumentStatus.Deprecated;
                oldDoc.SupersededByDocId = existing.DocId;
                await _rag.UpdateStatusAsync(oldDoc.DocId, "Deprecated", existing.DocId, ct);
            }
        }

        await _db.SaveChangesAsync(ct);

        return ToDto(existing);
    }

    internal static DocumentDto ToDto(EnterpriseDocument d) => new(
        d.Id, d.DocId, d.Title, d.Classification, d.GetAllowedGroups(),
        d.Status.ToString(), d.EffectiveFrom, d.SupersedesDocId, d.SupersededByDocId,
        d.ChunkCount, d.QuarantineReason);
}

public sealed record DeprecateDocumentCommand(string DocId, string? SupersededByDocId = null) : IRequest<DocumentDto?>;

public sealed class DeprecateDocumentCommandHandler : IRequestHandler<DeprecateDocumentCommand, DocumentDto?>
{
    private readonly IDocumentsDbContext _db;
    private readonly IRagIngestionClient _rag;

    public DeprecateDocumentCommandHandler(IDocumentsDbContext db, IRagIngestionClient rag)
    {
        _db = db;
        _rag = rag;
    }

    public async Task<DocumentDto?> Handle(DeprecateDocumentCommand request, CancellationToken ct)
    {
        var doc = await _db.FindByDocIdAsync(request.DocId.Trim(), ct);
        if (doc is null) return null;

        doc.Status = DocumentStatus.Deprecated;
        if (!string.IsNullOrWhiteSpace(request.SupersededByDocId))
            doc.SupersededByDocId = request.SupersededByDocId.Trim();

        await _rag.UpdateStatusAsync(doc.DocId, "Deprecated", doc.SupersededByDocId, ct);
        await _db.SaveChangesAsync(ct);
        return UploadDocumentCommandHandler.ToDto(doc);
    }
}

public sealed record ListDocumentsQuery(IReadOnlyList<string> CallerGroups, bool IsPrivilegedAuditor)
    : IRequest<IReadOnlyList<DocumentDto>>;

public sealed class ListDocumentsQueryHandler : IRequestHandler<ListDocumentsQuery, IReadOnlyList<DocumentDto>>
{
    private readonly IDocumentsDbContext _db;

    public ListDocumentsQueryHandler(IDocumentsDbContext db) => _db = db;

    public async Task<IReadOnlyList<DocumentDto>> Handle(ListDocumentsQuery request, CancellationToken ct)
    {
        var all = await _db.ListAllAsync(ct);
        var callerSet = request.CallerGroups.ToHashSet(StringComparer.OrdinalIgnoreCase);

        var filtered = request.IsPrivilegedAuditor
            ? all
            : all.Where(d => d.Status != DocumentStatus.Quarantined &&
                             d.GetAllowedGroups().Any(g => callerSet.Contains(g)));

        return filtered
            .OrderByDescending(d => d.CreatedAtUtc)
            .Select(UploadDocumentCommandHandler.ToDto)
            .ToList();
    }
}
