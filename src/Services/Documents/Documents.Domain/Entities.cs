namespace Documents.Domain.Entities;

public enum DocumentStatus
{
    Active = 1,
    Deprecated = 2,
    Quarantined = 3
}

public sealed class EnterpriseDocument
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string DocId { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string Classification { get; set; } = "Internal";
    public string AllowedGroupsCsv { get; set; } = "AllEmployees";
    public DocumentStatus Status { get; set; } = DocumentStatus.Active;
    public string EffectiveFrom { get; set; } = string.Empty;
    public string? SupersedesDocId { get; set; }
    public string? SupersededByDocId { get; set; }
    public int ChunkCount { get; set; }
    public string? QuarantineReason { get; set; }
    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;

    public IReadOnlyList<string> GetAllowedGroups()
        => AllowedGroupsCsv.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}
