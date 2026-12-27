using Auth.Application.Abstractions;
using Auth.Domain.Entities;
using Microsoft.EntityFrameworkCore;

namespace Auth.Infrastructure.Persistence;

public sealed class AuthDbContext : DbContext, IAuthDbContext
{
    public AuthDbContext(DbContextOptions<AuthDbContext> options) : base(options) { }

    public DbSet<User> UsersSet => Set<User>();
    public DbSet<UserRole> UserRoles => Set<UserRole>();
    public DbSet<UserGroup> UserGroups => Set<UserGroup>();
    public DbSet<RefreshToken> RefreshTokensSet => Set<RefreshToken>();

    public IQueryable<User> Users => UsersSet;
    public IQueryable<RefreshToken> RefreshTokens => RefreshTokensSet;

    public void AddRefreshToken(RefreshToken token) => RefreshTokensSet.Add(token);
    public void AddUser(User user) => UsersSet.Add(user);

    public Task<User?> FindUserByEmailWithClaimsAsync(string email, CancellationToken ct)
        => UsersSet
            .Include(u => u.UserRoles)
            .Include(u => u.UserGroups)
            .FirstOrDefaultAsync(u => u.Email == email, ct);

    public Task<User?> FindUserByIdWithClaimsAsync(Guid userId, CancellationToken ct)
        => UsersSet
            .Include(u => u.UserRoles)
            .Include(u => u.UserGroups)
            .FirstOrDefaultAsync(u => u.Id == userId, ct);

    public Task<RefreshToken?> FindRefreshTokenByHashAsync(string tokenHash, CancellationToken ct)
        => RefreshTokensSet.FirstOrDefaultAsync(t => t.TokenHash == tokenHash, ct);

    public Task<List<RefreshToken>> GetFamilyTokensAsync(Guid tokenFamilyId, CancellationToken ct)
        => RefreshTokensSet.Where(t => t.TokenFamilyId == tokenFamilyId).ToListAsync(ct);

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<User>(b =>
        {
            b.HasKey(x => x.Id);
            b.HasIndex(x => x.Email).IsUnique();
            b.Property(x => x.Email).HasMaxLength(180).IsRequired();
            b.Property(x => x.DisplayName).HasMaxLength(150).IsRequired();
            b.Property(x => x.Department).HasMaxLength(120);
        });

        modelBuilder.Entity<UserRole>(b =>
        {
            b.HasKey(x => x.Id);
            b.Property(x => x.RoleName).HasMaxLength(80).IsRequired();
            b.HasOne(x => x.User).WithMany(u => u.UserRoles).HasForeignKey(x => x.UserId);
        });

        modelBuilder.Entity<UserGroup>(b =>
        {
            b.HasKey(x => x.Id);
            b.Property(x => x.GroupName).HasMaxLength(80).IsRequired();
            b.HasOne(x => x.User).WithMany(u => u.UserGroups).HasForeignKey(x => x.UserId);
        });

        modelBuilder.Entity<RefreshToken>(b =>
        {
            b.HasKey(x => x.Id);
            b.HasIndex(x => x.TokenHash).IsUnique();
            b.HasIndex(x => x.TokenFamilyId);
            b.Property(x => x.TokenHash).HasMaxLength(128).IsRequired();
            b.Property(x => x.ReplacedByTokenHash).HasMaxLength(128);
            b.Property(x => x.RevokedReason).HasMaxLength(120);
            b.HasOne(x => x.User).WithMany(u => u.RefreshTokens).HasForeignKey(x => x.UserId);
        });
    }
}
