using Auth.Domain.Entities;

namespace Auth.Application.Abstractions;

public interface IAuthDbContext
{
    IQueryable<User> Users { get; }
    IQueryable<RefreshToken> RefreshTokens { get; }
    void AddRefreshToken(RefreshToken token);
    void AddUser(User user);
    Task<User?> FindUserByEmailWithClaimsAsync(string email, CancellationToken ct);
    Task<User?> FindUserByIdWithClaimsAsync(Guid userId, CancellationToken ct);
    Task<RefreshToken?> FindRefreshTokenByHashAsync(string tokenHash, CancellationToken ct);
    Task<List<RefreshToken>> GetFamilyTokensAsync(Guid tokenFamilyId, CancellationToken ct);
    Task<int> SaveChangesAsync(CancellationToken ct);
}

public interface IPasswordService
{
    string HashPassword(User user, string plainPassword);
    bool VerifyPassword(User user, string plainPassword, string storedHash);
}

public interface ITokenService
{
    string CreateAccessToken(User user, IEnumerable<string> roles, IEnumerable<string> groups);
    (string RawToken, string TokenHash) GenerateRefreshTokenPair();
    string HashToken(string rawToken);
    int RefreshTokenDays { get; }
}

public interface IAuditPublisher
{
    Task PublishAsync(
        string eventType,
        string userId,
        IEnumerable<string> userGroups,
        string action,
        string outcome,
        double riskScore,
        object details,
        CancellationToken ct);
}
