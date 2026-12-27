using System.Security.Claims;
using System.Text;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.IdentityModel.Tokens;
using MizanGuard.Observability;
using Yarp.ReverseProxy.Transforms;

const string DevFallbackJwtKey = "MizanGuard_Local_Dev_Signing_Key_Change_In_Production_2026!";

var builder = WebApplication.CreateBuilder(args);
builder.AddMizanGuardObservability("YarpApiGateway");

var configuredJwtKey = builder.Configuration["Jwt:Key"];
var isProd = builder.Environment.IsProduction();
var jwtKey = string.IsNullOrWhiteSpace(configuredJwtKey) ? DevFallbackJwtKey : configuredJwtKey;

// Security hardening: never silently allow a hardcoded/short JWT secret in Production
// unless explicitly opted into demo mode (MIZANGUARD_DEMO_MODE=true).
var isDemoMode = string.Equals(builder.Configuration["MIZANGUARD_DEMO_MODE"], "true", StringComparison.OrdinalIgnoreCase);
if (isProd && !isDemoMode && (jwtKey == DevFallbackJwtKey || jwtKey.Length < 32))
{
    throw new InvalidOperationException(
        "Production startup blocked: configure a strong Jwt:Key (>= 32 chars) or set MIZANGUARD_DEMO_MODE=true for local evaluation.");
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

builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("AuthenticatedUser", policy => policy.RequireAuthenticatedUser());
});

var permitLimit = int.TryParse(builder.Configuration["RateLimiting:PermitLimit"], out var pl) ? pl : 120;
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.OnRejected = async (ctx, ct) =>
    {
        ctx.HttpContext.Response.ContentType = "application/json";
        await ctx.HttpContext.Response.WriteAsync(
            "{\"error\":\"RateLimitExceeded\",\"message\":\"تعداد درخواست‌ها از حد مجاز عبور کرده است.\"}", ct);
    };
    options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(ctx =>
    {
        if (ctx.Request.Path.StartsWithSegments("/health") ||
            ctx.Request.Path.StartsWithSegments("/api/system/health") ||
            ctx.Request.Path.StartsWithSegments("/styles.css") ||
            ctx.Request.Path.StartsWithSegments("/app.js") ||
            ctx.Request.Path == "/")
        {
            return RateLimitPartition.GetNoLimiter("static-health");
        }
        var userKey = ctx.User.FindFirstValue(ClaimTypes.NameIdentifier)
                      ?? ctx.Connection.RemoteIpAddress?.ToString()
                      ?? "local";
        return RateLimitPartition.GetFixedWindowLimiter(userKey, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = permitLimit,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0,
            AutoReplenishment = true
        });
    });
});

builder.Services.AddHttpClient("HealthProbe", client => client.Timeout = TimeSpan.FromSeconds(3));

builder.Services.AddReverseProxy()
    .LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"))
    .AddTransforms(builderContext =>
    {
        builderContext.AddRequestTransform(transformContext =>
        {
            var req = transformContext.ProxyRequest;
            req.Headers.Remove("X-User-Id");
            req.Headers.Remove("X-User-Roles");
            req.Headers.Remove("X-Ad-Groups");
            req.Headers.Remove("X-Internal-Key");

            var user = transformContext.HttpContext.User;
            if (user.Identity?.IsAuthenticated == true)
            {
                var userId = user.FindFirstValue(ClaimTypes.NameIdentifier)
                             ?? user.FindFirstValue("sub")
                             ?? user.FindFirstValue(ClaimTypes.Email)
                             ?? "unknown";
                var roles = user.FindAll(ClaimTypes.Role).Select(c => c.Value).Distinct();
                var groups = user.FindAll("ad_group").Select(c => c.Value).Distinct();

                req.Headers.TryAddWithoutValidation("X-User-Id", userId);
                req.Headers.TryAddWithoutValidation("X-User-Roles", string.Join(",", roles));
                req.Headers.TryAddWithoutValidation("X-Ad-Groups", string.Join(",", groups));
            }

            if (transformContext.HttpContext.Items.TryGetValue(CorrelationConstants.HeaderName, out var corrObj)
                && corrObj is string corrId)
            {
                req.Headers.Remove(CorrelationConstants.HeaderName);
                req.Headers.TryAddWithoutValidation(CorrelationConstants.HeaderName, corrId);
            }

            return ValueTask.CompletedTask;
        });
    });

var app = builder.Build();

app.UseMizanGuardCorrelation();

// Enterprise HTTP security headers
app.Use(async (ctx, next) =>
{
    ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
    ctx.Response.Headers["X-Frame-Options"] = "DENY";
    ctx.Response.Headers["Referrer-Policy"] = "no-referrer";
    ctx.Response.Headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";
    await next();
});

// Strip client-supplied identity/internal headers BEFORE auth or routing
app.Use(async (ctx, next) =>
{
    var toRemove = ctx.Request.Headers.Keys
        .Where(k => k.StartsWith("X-User-", StringComparison.OrdinalIgnoreCase)
                 || k.StartsWith("X-Ad-", StringComparison.OrdinalIgnoreCase)
                 || k.StartsWith("X-Internal-", StringComparison.OrdinalIgnoreCase))
        .ToList();
    foreach (var key in toRemove)
        ctx.Request.Headers.Remove(key);

    await next();
});

app.UseDefaultFiles();
app.UseStaticFiles();

app.UseAuthentication();
app.UseRateLimiter();
app.UseAuthorization();

app.MapGet("/health", () => Results.Ok(new
{
    status = "healthy",
    service = "YarpApiGateway"
}));

app.MapGet("/api/system/health", async (IHttpClientFactory factory, IConfiguration config, CancellationToken ct) =>
{
    var client = factory.CreateClient("HealthProbe");
    async Task<bool> Probe(string url)
    {
        try
        {
            using var res = await client.GetAsync($"{url.TrimEnd('/')}/health", ct);
            return res.IsSuccessStatusCode;
        }
        catch { return false; }
    }

    var authUrl = config["ReverseProxy:Clusters:auth-cluster:Destinations:d1:Address"] ?? "http://127.0.0.1:5101";
    var docsUrl = config["ReverseProxy:Clusters:docs-cluster:Destinations:d1:Address"] ?? "http://127.0.0.1:5102";
    var auditUrl = config["ReverseProxy:Clusters:audit-cluster:Destinations:d1:Address"] ?? "http://127.0.0.1:5103";
    var ragUrl = config["ReverseProxy:Clusters:rag-cluster:Destinations:d1:Address"] ?? "http://127.0.0.1:5200";

    var tAuth = Probe(authUrl);
    var tDocs = Probe(docsUrl);
    var tAudit = Probe(auditUrl);
    var tRag = Probe(ragUrl);
    await Task.WhenAll(tAuth, tDocs, tAudit, tRag);

    return Results.Ok(new
    {
        gateway = true,
        auth = tAuth.Result,
        docs = tDocs.Result,
        audit = tAudit.Result,
        rag = tRag.Result
    });
});

app.MapReverseProxy();

app.Run();

public partial class Program { }
