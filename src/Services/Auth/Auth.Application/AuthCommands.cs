using Auth.Application.Abstractions;
using Auth.Domain.Entities;
using FluentValidation;
using MediatR;

namespace Auth.Application.Commands;

public sealed record UserDto(
    Guid Id,
    string Email,
    string DisplayName,
    string Department,
    IReadOnlyList<string> Roles,
    IReadOnlyList<string> Groups);

public sealed record AuthResult(
    bool Succeeded,
    string? ErrorCode = null,
    string? ErrorMessage = null,
    string? AccessToken = null,
    string? RefreshToken = null,
    UserDto? User = null);

public sealed record LoginCommand(string Email, string Password) : IRequest<AuthResult>;

public sealed class LoginCommandValidator : AbstractValidator<LoginCommand>
{
    public LoginCommandValidator()
    {
        RuleFor(x => x.Email).NotEmpty().EmailAddress();
        RuleFor(x => x.Password).NotEmpty().MinimumLength(6);
    }
}

public sealed class LoginCommandHandler : IRequestHandler<LoginCommand, AuthResult>
{
    private readonly IAuthDbContext _db;
    private readonly IPasswordService _passwords;
    private readonly ITokenService _tokens;
    private readonly IAuditPublisher _audit;

    public LoginCommandHandler(
        IAuthDbContext db,
        IPasswordService passwords,
        ITokenService tokens,
        IAuditPublisher audit)
    {
        _db = db;
        _passwords = passwords;
        _tokens = tokens;
        _audit = audit;
    }

    public async Task<AuthResult> Handle(LoginCommand request, CancellationToken ct)
    {
        var email = request.Email.Trim().ToLowerInvariant();
        var user = await _db.FindUserByEmailWithClaimsAsync(email, ct);
        if (user is null || !user.IsActive || !_passwords.VerifyPassword(user, request.Password, user.PasswordHash))
        {
            await _audit.PublishAsync(
                "AuthLoginFailed", email, Array.Empty<string>(), "auth:login", "Denied", 0.35,
                new { reason = "invalid_credentials" }, ct);
            return new AuthResult(false, "InvalidCredentials", "ایمیل یا رمز عبور نامعتبر است.");
        }

        var roles = user.UserRoles.Select(r => r.RoleName).Distinct().ToList();
        var groups = user.UserGroups.Select(g => g.GroupName).Distinct().ToList();

        var accessToken = _tokens.CreateAccessToken(user, roles, groups);
        var (rawRefresh, refreshHash) = _tokens.GenerateRefreshTokenPair();

        _db.AddRefreshToken(new RefreshToken
        {
            UserId = user.Id,
            TokenFamilyId = Guid.NewGuid(),
            TokenHash = refreshHash,
            ExpiresAtUtc = DateTime.UtcNow.AddDays(_tokens.RefreshTokenDays)
        });
        await _db.SaveChangesAsync(ct);

        await _audit.PublishAsync(
            "AuthLoginSucceeded", user.Email, groups, "auth:login", "Allowed", 0.0,
            new { roles, groups }, ct);

        return new AuthResult(
            true,
            AccessToken: accessToken,
            RefreshToken: rawRefresh,
            User: new UserDto(user.Id, user.Email, user.DisplayName, user.Department, roles, groups));
    }
}

public sealed record RefreshTokenCommand(string RefreshToken) : IRequest<AuthResult>;

public sealed class RefreshTokenCommandHandler : IRequestHandler<RefreshTokenCommand, AuthResult>
{
    private readonly IAuthDbContext _db;
    private readonly ITokenService _tokens;
    private readonly IAuditPublisher _audit;

    public RefreshTokenCommandHandler(
        IAuthDbContext db,
        ITokenService tokens,
        IAuditPublisher audit)
    {
        _db = db;
        _tokens = tokens;
        _audit = audit;
    }

    public async Task<AuthResult> Handle(RefreshTokenCommand request, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.RefreshToken))
            return new AuthResult(false, "InvalidToken", "Refresh token خالی است.");

        var presentedHash = _tokens.HashToken(request.RefreshToken);
        var stored = await _db.FindRefreshTokenByHashAsync(presentedHash, ct);
        if (stored is null)
            return new AuthResult(false, "InvalidToken", "Refresh token نامعتبر است.");

        // REUSE DETECTION: If a previously rotated/revoked token is presented, revoke the ENTIRE family!
        if (stored.RevokedAtUtc is not null)
        {
            var family = await _db.GetFamilyTokensAsync(stored.TokenFamilyId, ct);
            var now = DateTime.UtcNow;
            foreach (var tok in family.Where(t => t.RevokedAtUtc is null))
            {
                tok.RevokedAtUtc = now;
                tok.RevokedReason = "TokenReuseDetected";
            }
            await _db.SaveChangesAsync(ct);

            await _audit.PublishAsync(
                "TokenReuseDetected", stored.UserId.ToString(), Array.Empty<string>(),
                "auth:refresh", "FamilyRevoked", 0.99,
                new { tokenFamilyId = stored.TokenFamilyId }, ct);

            return new AuthResult(
                false,
                "TokenReuseDetected",
                "تشخیص استفاده مجدد از توکن چرخش‌یافته؛ کل نشست باطل شد.");
        }

        if (DateTime.UtcNow >= stored.ExpiresAtUtc)
            return new AuthResult(false, "TokenExpired", "Refresh token منقضی شده است.");

        var user = await _db.FindUserByIdWithClaimsAsync(stored.UserId, ct);
        if (user is null || !user.IsActive)
            return new AuthResult(false, "UserInactive", "حساب کاربری غیرفعال است.");

        var roles = user.UserRoles.Select(r => r.RoleName).Distinct().ToList();
        var groups = user.UserGroups.Select(g => g.GroupName).Distinct().ToList();

        var (newRawRefresh, newRefreshHash) = _tokens.GenerateRefreshTokenPair();
        stored.RevokedAtUtc = DateTime.UtcNow;
        stored.RevokedReason = "Rotated";
        stored.ReplacedByTokenHash = newRefreshHash;

        _db.AddRefreshToken(new RefreshToken
        {
            UserId = user.Id,
            TokenFamilyId = stored.TokenFamilyId,
            TokenHash = newRefreshHash,
            ExpiresAtUtc = DateTime.UtcNow.AddDays(_tokens.RefreshTokenDays)
        });
        await _db.SaveChangesAsync(ct);

        var newAccessToken = _tokens.CreateAccessToken(user, roles, groups);
        return new AuthResult(
            true,
            AccessToken: newAccessToken,
            RefreshToken: newRawRefresh,
            User: new UserDto(user.Id, user.Email, user.DisplayName, user.Department, roles, groups));
    }
}

public sealed record LogoutCommand(string RefreshToken) : IRequest<bool>;

public sealed class LogoutCommandHandler : IRequestHandler<LogoutCommand, bool>
{
    private readonly IAuthDbContext _db;
    private readonly ITokenService _tokens;

    public LogoutCommandHandler(IAuthDbContext db, ITokenService tokens)
    {
        _db = db;
        _tokens = tokens;
    }

    public async Task<bool> Handle(LogoutCommand request, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.RefreshToken)) return false;
        var hash = _tokens.HashToken(request.RefreshToken);
        var stored = await _db.FindRefreshTokenByHashAsync(hash, ct);
        if (stored is null || stored.RevokedAtUtc is not null) return false;

        stored.RevokedAtUtc = DateTime.UtcNow;
        stored.RevokedReason = "Logout";
        await _db.SaveChangesAsync(ct);
        return true;
    }
}
