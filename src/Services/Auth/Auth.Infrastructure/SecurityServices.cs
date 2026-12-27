using System.IdentityModel.Tokens.Jwt;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Auth.Application.Abstractions;
using Auth.Domain.Entities;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.IdentityModel.Tokens;

namespace Auth.Infrastructure.Services;

public sealed class PasswordService : IPasswordService
{
    private readonly PasswordHasher<User> _hasher = new();

    public string HashPassword(User user, string plainPassword)
        => _hasher.HashPassword(user, plainPassword);

    public bool VerifyPassword(User user, string plainPassword, string storedHash)
        => _hasher.VerifyHashedPassword(user, storedHash, plainPassword) != PasswordVerificationResult.Failed;
}

public sealed class JwtTokenService : ITokenService
{
    private readonly string _issuer;
    private readonly string _audience;
    private readonly string _key;
    private readonly int _accessMinutes;

    public int RefreshTokenDays { get; }

    public JwtTokenService(IConfiguration config)
    {
        _issuer = config["Jwt:Issuer"] ?? "MizanGuard";
        _audience = config["Jwt:Audience"] ?? "MizanGuardClients";
        _key = config["Jwt:Key"] ?? "MizanGuard_Local_Dev_Signing_Key_Change_In_Production_2026!";
        _accessMinutes = int.TryParse(config["Jwt:AccessTokenMinutes"], out var m) ? m : 30;
        RefreshTokenDays = int.TryParse(config["Jwt:RefreshTokenDays"], out var d) ? d : 7;
    }

    public string CreateAccessToken(User user, IEnumerable<string> roles, IEnumerable<string> groups)
    {
        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
            new(JwtRegisteredClaimNames.Email, user.Email),
            new("display_name", user.DisplayName),
            new("department", user.Department),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("N"))
        };

        foreach (var role in roles)
            claims.Add(new Claim(ClaimTypes.Role, role));

        foreach (var group in groups)
            claims.Add(new Claim("ad_group", group));

        var creds = new SigningCredentials(
            new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_key)),
            SecurityAlgorithms.HmacSha256);

        var token = new JwtSecurityToken(
            issuer: _issuer,
            audience: _audience,
            claims: claims,
            expires: DateTime.UtcNow.AddMinutes(_accessMinutes),
            signingCredentials: creds);

        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    public (string RawToken, string TokenHash) GenerateRefreshTokenPair()
    {
        var bytes = RandomNumberGenerator.GetBytes(48);
        var raw = Convert.ToBase64String(bytes);
        return (raw, HashToken(raw));
    }

    public string HashToken(string rawToken)
    {
        var digest = SHA256.HashData(Encoding.UTF8.GetBytes(rawToken));
        return Convert.ToHexString(digest).ToLowerInvariant();
    }
}

public sealed class HttpAuditPublisher : IAuditPublisher
{
    private readonly HttpClient _http;
    private readonly string? _auditUrl;

    public HttpAuditPublisher(HttpClient http, IConfiguration config)
    {
        _http = http;
        _auditUrl = config["Services:AuditUrl"]?.TrimEnd('/');
    }

    public async Task PublishAsync(
        string eventType,
        string userId,
        IEnumerable<string> userGroups,
        string action,
        string outcome,
        double riskScore,
        object details,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(_auditUrl)) return;
        try
        {
            await _http.PostAsJsonAsync($"{_auditUrl}/internal/audit", new
            {
                eventType,
                correlationId = Guid.NewGuid().ToString("N"),
                userId,
                userGroups = userGroups.ToArray(),
                action,
                outcome,
                riskScore,
                details,
                latencyMs = 0.0
            }, ct);
        }
        catch
        {
            // Audit emission must not take down authentication flow
        }
    }
}
