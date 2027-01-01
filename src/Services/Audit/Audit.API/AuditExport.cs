using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Audit.API;

/// <summary>
/// Serialization helpers for the audit export endpoints. Kept separate from
/// the HTTP layer so the CSV escaping and role check can be unit tested
/// without hosting the service.
/// </summary>
public static class AuditExport
{
    /// <summary>
    /// Hard cap for a single export. Deliberately higher than the 200-event
    /// cap on the list endpoint: an export that silently stopped at the
    /// list cap would look complete while dropping older events.
    /// </summary>
    public const int MaxExportEvents = 1000;

    /// <summary>
    /// True when the gateway-injected X-User-Roles header carries the Admin
    /// or SecOps role. The gateway strips any client-supplied copy of the
    /// header and re-injects it from the JWT, so this cannot be spoofed
    /// from the browser.
    /// </summary>
    public static bool IsAuditor(string? rolesHeader)
    {
        if (string.IsNullOrWhiteSpace(rolesHeader)) return false;
        return rolesHeader
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Any(r => r.Equals("Admin", StringComparison.OrdinalIgnoreCase)
                   || r.Equals("SecOps", StringComparison.OrdinalIgnoreCase));
    }

    public static string ToJson(IReadOnlyList<AuditEvent> events) =>
        // Web defaults keep the export shape identical to /api/audit/events.
        JsonSerializer.Serialize(events, new JsonSerializerOptions(JsonSerializerDefaults.Web) { WriteIndented = true });

    /// <summary>
    /// RFC 4180 CSV with a UTF-8 BOM so Persian text opens correctly in
    /// Excel. UserGroups is flattened with ';' and Details as compact JSON.
    /// </summary>
    public static string ToCsv(IReadOnlyList<AuditEvent> events)
    {
        var sb = new StringBuilder();
        sb.Append('\uFEFF');
        sb.Append("Id,TimestampUtc,EventType,CorrelationId,UserId,UserGroups,Action,Outcome,RiskScore,LatencyMs,Details\r\n");
        foreach (var e in events)
        {
            sb.Append(Escape(e.Id)).Append(',')
              .Append(Escape(e.TimestampUtc.ToString("o", CultureInfo.InvariantCulture))).Append(',')
              .Append(Escape(e.EventType)).Append(',')
              .Append(Escape(e.CorrelationId)).Append(',')
              .Append(Escape(e.UserId)).Append(',')
              .Append(Escape(string.Join(";", e.UserGroups ?? Array.Empty<string>()))).Append(',')
              .Append(Escape(e.Action)).Append(',')
              .Append(Escape(e.Outcome)).Append(',')
              .Append(e.RiskScore.ToString(CultureInfo.InvariantCulture)).Append(',')
              .Append(e.LatencyMs.ToString(CultureInfo.InvariantCulture)).Append(',')
              .Append(Escape(e.Details is null ? string.Empty : JsonSerializer.Serialize(e.Details)))
              .Append("\r\n");
        }
        return sb.ToString();
    }

    private static string Escape(string? value)
    {
        var text = value ?? string.Empty;
        // Neutralize spreadsheet formula injection: a cell starting with
        // =, +, - or @ would be evaluated as a formula by Excel/Sheets.
        var trimmed = text.TrimStart();
        if (trimmed.Length > 0 && trimmed[0] is '=' or '+' or '-' or '@')
            text = "'" + text;
        if (text.IndexOfAny(new[] { ',', '"', '\r', '\n' }) < 0)
            return text;
        return "\"" + text.Replace("\"", "\"\"") + "\"";
    }
}
