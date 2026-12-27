using System.Net;
using System.Net.Http.Headers;
using Microsoft.AspNetCore.Mvc.Testing;

namespace Gateway.Tests;

public sealed class GatewaySecurityTests : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly WebApplicationFactory<Program> _factory;

    public GatewaySecurityTests(WebApplicationFactory<Program> factory)
    {
        _factory = factory;
    }

    [Fact]
    public async Task HealthEndpoint_ReturnsOk_AndEchoesCorrelationId_AndSecurityHeaders()
    {
        var client = _factory.CreateClient();
        using var req = new HttpRequestMessage(HttpMethod.Get, "/health");
        req.Headers.Add("X-Correlation-Id", "test-corr-123");

        var res = await client.SendAsync(req);

        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        Assert.Equal("test-corr-123", res.Headers.GetValues("X-Correlation-Id").Single());
        Assert.Equal("nosniff", res.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("DENY", res.Headers.GetValues("X-Frame-Options").Single());
        Assert.Equal("no-referrer", res.Headers.GetValues("Referrer-Policy").Single());
    }

    [Fact]
    public async Task ProtectedRagRoute_RejectsUnauthenticatedRequest_EvenWithSpoofedGroupHeader()
    {
        var client = _factory.CreateClient();
        using var req = new HttpRequestMessage(HttpMethod.Post, "/api/rag/query");
        req.Headers.Add("X-Ad-Groups", "Executive,Admin");
        req.Headers.Add("X-User-Roles", "Admin");

        var res = await client.SendAsync(req);

        Assert.Equal(HttpStatusCode.Unauthorized, res.StatusCode);
        Assert.True(res.Headers.Contains("X-Correlation-Id"));
    }

    [Fact]
    public async Task ProtectedRagRoute_RejectsTamperedJwtToken()
    {
        var client = _factory.CreateClient();
        using var req = new HttpRequestMessage(HttpMethod.Post, "/api/rag/query");
        req.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMiLCJhZF9ncm91cCI6IkV4ZWN1dGl2ZSJ9.TAMPERED_SIGNATURE");

        var res = await client.SendAsync(req);

        Assert.Equal(HttpStatusCode.Unauthorized, res.StatusCode);
    }

    [Fact]
    public async Task ProtectedDocsRoute_RejectsUnauthenticatedRequest()
    {
        var client = _factory.CreateClient();
        var res = await client.GetAsync("/api/docs");
        Assert.Equal(HttpStatusCode.Unauthorized, res.StatusCode);
    }

    [Fact]
    public async Task Gateway_ServesRtlControlCenterIndexPage()
    {
        var client = _factory.CreateClient();
        var res = await client.GetAsync("/");
        var html = await res.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.OK, res.StatusCode);
        Assert.Contains("MizanGuard", html);
        Assert.Contains("dir=\"rtl\"", html);
    }
}
