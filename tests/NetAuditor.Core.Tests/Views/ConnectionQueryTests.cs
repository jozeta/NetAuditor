using System.Diagnostics;
using System.Net;
using NetAuditor.Core.Views;

namespace NetAuditor.Core.Tests.Views;

public class ConnectionQueryTests
{
    private static ConnectionFacts Row(string app = @"C:\Program Files\Google\Chrome\Application\chrome.exe", string? host = "www.example.com",
        string remote = "93.184.216.34", int rport = 443, int lport = 50000, string proto = "TCP", string dir = "Outbound", string? country = "US",
        string? org = "Example Org", string? service = null, bool open = true, string? signature = "Valid", string? rule = null) => new()
    {
        ProcessPath = app, Hostname = host, RemoteAddress = IPAddress.Parse(remote), RemotePort = rport, LocalPort = lport, Protocol = proto,
        Direction = dir, Country = country, Organisation = org, Service = service, Open = open, SignatureStatus = signature,
        RuleNames = rule is null ? [] : [rule], Profile = "Private",
    };

    private static bool M(string query, ConnectionFacts row) => ConnectionQuery.Parse(query).Matches(row);

    [Theory]
    [InlineData("app:chrome", true)]
    [InlineData("app:CHROME.exe", true)]
    [InlineData("app:firefox", false)]
    [InlineData("country:US", true)]
    [InlineData("country:se", false)]
    [InlineData("port:443", true)]
    [InlineData("port:50000", true)]          // either end
    [InlineData("rport:50000", false)]
    [InlineData("port:400-500", true)]
    [InlineData("proto:udp", false)]
    [InlineData("dir:out", true)]
    [InlineData("dir:in", false)]
    [InlineData("host:example", true)]
    [InlineData("ip:93.184.0.0/16", true)]
    [InlineData("ip:10.0.0.0/8", false)]
    [InlineData("org:\"example org\"", true)]
    [InlineData("state:open", true)]
    [InlineData("signed:yes", true)]
    [InlineData("profile:public", false)]
    [InlineData("example", true)]              // free text
    [InlineData("", true)]
    public void Single_filters(string query, bool expected) => Assert.Equal(expected, M(query, Row()));

    [Fact]
    public void Same_key_is_or_different_keys_are_and()
    {
        Assert.True(M("country:US country:SE", Row()));
        Assert.False(M("country:US port:80", Row()));
        Assert.True(M("app:chrome country:US port:443", Row()));
    }

    [Fact]
    public void Exclusions_remove_matches()
    {
        Assert.False(M("-port:443", Row()));
        Assert.True(M("app:chrome -country:SE", Row()));
        Assert.False(M("app:chrome -host:example", Row()));
    }

    [Fact]
    public void Unknown_values_never_match_a_positive_filter_and_never_match_an_exclusion()
    {
        var noCountry = Row(country: null, host: null);
        Assert.False(M("country:US", noCountry));
        Assert.True(M("-country:US", noCountry)); // not known to be US
        Assert.True(M("country:unknown", noCountry));
        Assert.True(M("host:unknown", noCountry));
    }

    [Fact]
    public void Errors_name_the_problem()
    {
        var q = ConnectionQuery.Parse("colour:red port:abc port:70000 ip:999.1.1.1");
        Assert.Equal(4, q.Errors.Count);
        Assert.Contains(q.Errors, e => e.Contains("Unknown filter \"colour\"", StringComparison.Ordinal));
        Assert.Contains(q.Errors, e => e.Contains("port", StringComparison.Ordinal));
    }

    [Fact]
    public void Rule_filter_matches_rule_names()
    {
        Assert.True(M("rule:\"Chrome mDNS\"", Row(rule: "Google Chrome (mDNS-In)") with { RuleNames = ["Chrome mDNS"] }));
        Assert.True(M("rule:default", Row()));  // no rule = default action
    }

    [Fact]
    public void Fifty_thousand_rows_filter_quickly()
    {
        var rows = Enumerable.Range(0, 50_000).Select(i => Row(app: $@"C:\Apps\app{i % 300}.exe", remote: $"10.{i % 250}.{i / 250 % 250}.1",
            rport: i % 2 == 0 ? 443 : 80, country: i % 3 == 0 ? "US" : "SE")).ToList();
        var q = ConnectionQuery.Parse("app:app1 country:US -port:80");
        var sw = Stopwatch.StartNew();
        int n = rows.Count(q.Matches);
        sw.Stop();
        Assert.True(n > 0);
        Assert.True(sw.ElapsedMilliseconds < 500, $"{sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void Host_wildcard_matches_the_domain_and_its_subdomains_only()
    {
        Assert.True(M("host:*.example.com", Row(host: "www.example.com")));
        Assert.True(M("host:*.example.com", Row(host: "example.com")));
        Assert.False(M("host:*.example.com", Row(host: "badexample.com")));
        Assert.False(M("host:*.example.com", Row(host: "example.com.evil.net")));
    }
}
