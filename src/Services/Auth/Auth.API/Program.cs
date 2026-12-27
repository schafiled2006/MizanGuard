using System.Security.Claims;
using System.Text;
using Auth.Application.Abstractions;
using Auth.Application.Commands;
using Auth.Infrastructure.Persistence;
using Auth.Infrastructure.Services;
using FluentValidation;
using MediatR;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using MizanGuard.Observability;

var builder = WebApplication.CreateBuilder(args);
builder.AddMizanGuardObservability("AuthService");

var dbProvider = builder.Configuration["DatabaseProvider"] ?? "Sqlite";
var connString = builder.Configuration.GetConnectionString("AuthDb");

builder.Services.AddDbContext<AuthDbContext>(options =>
{
    if (string.Equals(dbProvider, "SqlServer", StringComparison.OrdinalIgnoreCase))
        options.UseSqlServer(connString ?? "Server=(localdb)\\mssqllocaldb;Database=MizanGuardAuth;Trusted_Connection=True;TrustServerCertificate=True;");
    else
        options.UseSqlite(connString ?? "Data Source=mizanguard_auth.db");
});

builder.Services.AddScoped<IAuthDbContext>(sp => sp.GetRequiredService<AuthDbContext>());
builder.Services.AddSingleton<IPasswordService, PasswordService>();
builder.Services.AddSingleton<ITokenService, JwtTokenService>();
builder.Services.AddHttpClient<IAuditPublisher, HttpAuditPublisher>();

builder.Services.AddMediatR(cfg => cfg.RegisterServicesFromAssemblyContaining<LoginCommand>());
builder.Services.AddValidatorsFromAssemblyContaining<LoginCommandValidator>();

var configuredJwtKey = builder.Configuration["Jwt:Key"];
const string devFallbackKey = "MizanGuard_Local_Dev_Signing_Key_Change_In_Production_2026!";
var jwtKey = string.IsNullOrWhiteSpace(configuredJwtKey) ? devFallbackKey : configuredJwtKey;
var isDemoMode = string.Equals(builder.Configuration["MIZANGUARD_DEMO_MODE"], "true", StringComparison.OrdinalIgnoreCase);
if (builder.Environment.IsProduction() && !isDemoMode && (jwtKey == devFallbackKey || jwtKey.Length < 32))
{
    throw new InvalidOperationException(
        "Production startup blocked: configure a strong Jwt:Key (>= 32 chars) or set MIZANGUARD_DEMO_MODE=true.");
}
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = builder.Configuration["Jwt:Issuer"] ?? "MizanGuard",
            ValidateAudience = true,
            ValidAudience = builder.Configuration["Jwt:Audience"] ?? "MizanGuardClients",
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtKey)),
            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromSeconds(30)
        };
    });
builder.Services.AddAuthorization();

var app = builder.Build();
app.UseMizanGuardCorrelation();
app.UseAuthentication();
app.UseAuthorization();

using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();
    var pw = scope.ServiceProvider.GetRequiredService<IPasswordService>();
    await AuthDbSeeder.SeedAsync(db, pw);
}

app.MapGet("/health", () => Results.Ok(new
{
    status = "healthy",
    service = "AuthService",
    databaseProvider = dbProvider
}));

app.MapPost("/api/auth/login", async (LoginCommand cmd, IMediator mediator, CancellationToken ct) =>
{
    var res = await mediator.Send(cmd, ct);
    return res.Succeeded ? Results.Ok(res) : Results.Unauthorized();
});

app.MapPost("/api/auth/refresh", async (RefreshTokenCommand cmd, IMediator mediator, CancellationToken ct) =>
{
    var res = await mediator.Send(cmd, ct);
    return res.Succeeded ? Results.Ok(res) : Results.Json(res, statusCode: StatusCodes.Status401Unauthorized);
});

app.MapPost("/api/auth/logout", async (LogoutCommand cmd, IMediator mediator, CancellationToken ct) =>
{
    var ok = await mediator.Send(cmd, ct);
    return ok ? Results.Ok(new { revoked = true }) : Results.NotFound();
});

app.MapGet("/api/auth/me", (ClaimsPrincipal user) =>
{
    var roles = user.FindAll(ClaimTypes.Role).Select(c => c.Value).ToArray();
    var groups = user.FindAll("ad_group").Select(c => c.Value).ToArray();
    return Results.Ok(new
    {
        id = user.FindFirstValue(ClaimTypes.NameIdentifier) ?? user.FindFirstValue("sub"),
        email = user.FindFirstValue(ClaimTypes.Email) ?? user.FindFirstValue("email"),
        displayName = user.FindFirstValue("display_name"),
        roles,
        groups
    });
}).RequireAuthorization();

app.Run();
