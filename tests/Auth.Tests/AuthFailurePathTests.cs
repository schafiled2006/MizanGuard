using Auth.Application.Commands;
using Auth.Domain.Entities;
using Auth.Infrastructure.Persistence;
using Auth.Infrastructure.Services;
using Microsoft.EntityFrameworkCore;

namespace Auth.Tests;

/// <summary>
/// Covers the authentication failure paths that must never issue tokens:
/// wrong password, inactive accounts, expired refresh tokens, and logout
/// revoking the presented refresh token.
/// </summary>
public sealed class AuthFailurePathTests
{
    private const string Password = "Demo@12345";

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

    private static async Task<User> SeedUserAsync(
        AuthDbContext db, PasswordService pw, string email, bool isActive = true)
    {
        var user = new User
        {
            Email = email,
            DisplayName = "Test User",
            Department = "IT",
            IsActive = isActive,
            UserRoles = { new UserRole { RoleName = "Employee" } },
            UserGroups = { new UserGroup { GroupName = "AllEmployees" } }
        };
        user.PasswordHash = pw.HashPassword(user, Password);
        db.AddUser(user);
        await db.SaveChangesAsync(CancellationToken.None);
        return user;
    }

    private static async Task<string> SeedRefreshTokenAsync(
        AuthDbContext db, JwtTokenService jwt, User user, DateTime expiresAtUtc)
    {
        var (rawToken, tokenHash) = jwt.GenerateRefreshTokenPair();
        db.AddRefreshToken(new RefreshToken
        {
            UserId = user.Id,
            TokenFamilyId = Guid.NewGuid(),
            TokenHash = tokenHash,
            ExpiresAtUtc = expiresAtUtc
        });
        await db.SaveChangesAsync(CancellationToken.None);
        return rawToken;
    }

    [Fact]
    public async Task Login_WithWrongPassword_IsDenied_AndIssuesNoTokens()
    {
        var (db, pw, jwt, audit) = CreateContext();
        await SeedUserAsync(db, pw, "employee@mizanguard.local");

        var res = await new LoginCommandHandler(db, pw, jwt, audit)
            .Handle(new LoginCommand("employee@mizanguard.local", "Wrong@12345"), CancellationToken.None);

        Assert.False(res.Succeeded);
        Assert.Equal("InvalidCredentials", res.ErrorCode);
        Assert.Null(res.AccessToken);
        Assert.Null(res.RefreshToken);
        Assert.Contains("AuthLoginFailed", audit.Events);
        Assert.Empty(await db.RefreshTokensSet.ToListAsync());
    }

    [Fact]
    public async Task Login_ForInactiveUser_IsDenied_EvenWithCorrectPassword()
    {
        var (db, pw, jwt, audit) = CreateContext();
        await SeedUserAsync(db, pw, "disabled@mizanguard.local", isActive: false);

        var res = await new LoginCommandHandler(db, pw, jwt, audit)
            .Handle(new LoginCommand("disabled@mizanguard.local", Password), CancellationToken.None);

        Assert.False(res.Succeeded);
        Assert.Equal("InvalidCredentials", res.ErrorCode);
        Assert.Null(res.AccessToken);
        Assert.Null(res.RefreshToken);
        Assert.Contains("AuthLoginFailed", audit.Events);
        Assert.Empty(await db.RefreshTokensSet.ToListAsync());
    }

    [Fact]
    public async Task Refresh_WithExpiredToken_IsDenied_AndIssuesNoTokens()
    {
        var (db, pw, jwt, audit) = CreateContext();
        var user = await SeedUserAsync(db, pw, "employee@mizanguard.local");
        var rawToken = await SeedRefreshTokenAsync(
            db, jwt, user, DateTime.UtcNow.AddMinutes(-1));

        var res = await new RefreshTokenCommandHandler(db, jwt, audit)
            .Handle(new RefreshTokenCommand(rawToken), CancellationToken.None);

        Assert.False(res.Succeeded);
        Assert.Equal("TokenExpired", res.ErrorCode);
        Assert.Null(res.AccessToken);
        Assert.Null(res.RefreshToken);
        // The expired token must not be rotated into a fresh one.
        Assert.Single(await db.RefreshTokensSet.ToListAsync());
    }

    [Fact]
    public async Task Refresh_ForInactiveUser_IsDenied()
    {
        var (db, pw, jwt, audit) = CreateContext();
        var user = await SeedUserAsync(db, pw, "disabled@mizanguard.local", isActive: false);
        var rawToken = await SeedRefreshTokenAsync(
            db, jwt, user, DateTime.UtcNow.AddDays(1));

        var res = await new RefreshTokenCommandHandler(db, jwt, audit)
            .Handle(new RefreshTokenCommand(rawToken), CancellationToken.None);

        Assert.False(res.Succeeded);
        Assert.Equal("UserInactive", res.ErrorCode);
        Assert.Null(res.AccessToken);
        Assert.Null(res.RefreshToken);
        Assert.Single(await db.RefreshTokensSet.ToListAsync());
    }

    [Fact]
    public async Task Logout_RevokesRefreshToken_AndIsNotRepeatable()
    {
        var (db, pw, jwt, audit) = CreateContext();
        await SeedUserAsync(db, pw, "employee@mizanguard.local");

        var login = await new LoginCommandHandler(db, pw, jwt, audit)
            .Handle(new LoginCommand("employee@mizanguard.local", Password), CancellationToken.None);
        Assert.True(login.Succeeded);
        Assert.NotNull(login.RefreshToken);

        var logout = new LogoutCommandHandler(db, jwt);
        var first = await logout.Handle(new LogoutCommand(login.RefreshToken!), CancellationToken.None);
        Assert.True(first);

        var stored = await db.RefreshTokensSet.SingleAsync();
        Assert.NotNull(stored.RevokedAtUtc);
        Assert.Equal("Logout", stored.RevokedReason);
        Assert.False(stored.IsActive);

        // Logging out again with the same (now revoked) token reports false
        // instead of silently succeeding.
        var second = await logout.Handle(new LogoutCommand(login.RefreshToken!), CancellationToken.None);
        Assert.False(second);
    }

    [Fact]
    public async Task Logout_WithUnknownToken_ReturnsFalse()
    {
        var (db, pw, jwt, _) = CreateContext();
        await SeedUserAsync(db, pw, "employee@mizanguard.local");

        var res = await new LogoutCommandHandler(db, jwt)
            .Handle(new LogoutCommand("not-a-real-refresh-token"), CancellationToken.None);

        Assert.False(res);
        Assert.Empty(await db.RefreshTokensSet.ToListAsync());
    }
}
