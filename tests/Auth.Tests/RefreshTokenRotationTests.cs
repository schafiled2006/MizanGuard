using Auth.Application.Abstractions;
using Auth.Application.Commands;
using Auth.Domain.Entities;
using Auth.Infrastructure.Persistence;
using Auth.Infrastructure.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Primitives;

namespace Auth.Tests;

internal sealed class SimpleConfig(Dictionary<string, string?> values) : IConfiguration
{
    public string? this[string key]
    {
        get => values.TryGetValue(key, out var v) ? v : null;
        set => values[key] = value;
    }
    public IEnumerable<IConfigurationSection> GetChildren() => Array.Empty<IConfigurationSection>();
    public IChangeToken GetReloadToken() => throw new NotSupportedException();
    public IConfigurationSection GetSection(string key) => throw new NotSupportedException();
}

internal sealed class CapturingAuditPublisher : IAuditPublisher
{
    public List<string> Events { get; } = new();

    public Task PublishAsync(
        string eventType, string userId, IEnumerable<string> userGroups,
        string action, string outcome, double riskScore, object details, CancellationToken ct)
    {
        Events.Add(eventType);
        return Task.CompletedTask;
    }
}

public sealed class RefreshTokenRotationTests
{
    private static (AuthDbContext Db, PasswordService Pw, JwtTokenService Jwt, CapturingAuditPublisher Audit) CreateContext()
    {
        var opts = new DbContextOptionsBuilder<AuthDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString("N"))
            .Options;
        var db = new AuthDbContext(opts);
        var pw = new PasswordService();
        var cfg = new SimpleConfig(new Dictionary<string, string?>
            {
                ["Jwt:Issuer"] = "MizanGuard",
                ["Jwt:Audience"] = "MizanGuardClients",
                ["Jwt:Key"] = "SuperSecret_UnitTest_Signing_Key_2026_1234567890!",
                ["Jwt:AccessTokenMinutes"] = "15",
                ["Jwt:RefreshTokenDays"] = "7"
            });
        return (db, pw, new JwtTokenService(cfg), new CapturingAuditPublisher());
    }

    [Fact]
    public async Task Login_StoresOnlySha256Hash_NeverRawRefreshToken()
    {
        var (db, pw, jwt, audit) = CreateContext();
        var user = new User
        {
            Email = "intern@mizanguard.local",
            DisplayName = "Intern",
            Department = "IT",
            UserRoles = { new UserRole { RoleName = "Employee" } },
            UserGroups = { new UserGroup { GroupName = "AllEmployees" } }
        };
        user.PasswordHash = pw.HashPassword(user, "Demo@12345");
        db.AddUser(user);
        await db.SaveChangesAsync(CancellationToken.None);

        var handler = new LoginCommandHandler(db, pw, jwt, audit);
        var res = await handler.Handle(new LoginCommand("intern@mizanguard.local", "Demo@12345"), CancellationToken.None);

        Assert.True(res.Succeeded);
        Assert.NotNull(res.RefreshToken);
        var stored = await db.RefreshTokensSet.SingleAsync();
        Assert.NotEqual(res.RefreshToken, stored.TokenHash);
        Assert.Equal(jwt.HashToken(res.RefreshToken!), stored.TokenHash);
    }

    [Fact]
    public async Task ReplayingRotatedRefreshToken_RevokesEntireFamily_AndAuditsReuse()
    {
        var (db, pw, jwt, audit) = CreateContext();
        var user = new User
        {
            Email = "finance@mizanguard.local",
            DisplayName = "Finance",
            Department = "Finance",
            UserRoles = { new UserRole { RoleName = "FinanceManager" } },
            UserGroups = { new UserGroup { GroupName = "Finance" }, new UserGroup { GroupName = "Executive" } }
        };
        user.PasswordHash = pw.HashPassword(user, "Demo@12345");
        db.AddUser(user);
        await db.SaveChangesAsync(CancellationToken.None);

        var login = await new LoginCommandHandler(db, pw, jwt, audit)
            .Handle(new LoginCommand("finance@mizanguard.local", "Demo@12345"), CancellationToken.None);
        var originalRefresh = login.RefreshToken!;

        var refreshHandler = new RefreshTokenCommandHandler(db, jwt, audit);
        var rotated = await refreshHandler.Handle(new RefreshTokenCommand(originalRefresh), CancellationToken.None);
        Assert.True(rotated.Succeeded);
        Assert.NotEqual(originalRefresh, rotated.RefreshToken);

        // Replay attack using stolen original token
        var replay = await refreshHandler.Handle(new RefreshTokenCommand(originalRefresh), CancellationToken.None);
        Assert.False(replay.Succeeded);
        Assert.Equal("TokenReuseDetected", replay.ErrorCode);
        Assert.Contains("TokenReuseDetected", audit.Events);

        // Even the legitimate latest token in that family must now be revoked
        var tokens = await db.RefreshTokensSet.ToListAsync();
        Assert.All(tokens, t => Assert.NotNull(t.RevokedAtUtc));
    }
}
