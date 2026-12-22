using System.Net;
using NetAuditor.Core.Geo;

namespace NetAuditor.Core.Tests.Geo;

public class WorldMapTests
{
    private const string Sample = """
        {"source":"Natural Earth test","countries":[
          {"c":"SE","n":"Sweden","lx":1500,"ly":6200,"p":[[1100,5500,2400,5500,2400,6900,1100,6900]]},
          {"c":"","n":"Somaliland","lx":4600,"ly":1000,"p":[[4300,800,4800,800,4800,1100]]}
        ]}
        """;

    [Fact]
    public void Parses_countries_outlines_and_label_points()
    {
        var map = WorldMap.Parse(Sample);
        Assert.Equal("Natural Earth test", map.Source);
        Assert.Equal(2, map.Countries.Length);
        var se = map.Find("se");
        Assert.NotNull(se);
        Assert.Equal("Sweden", se.Name);
        Assert.Equal(15.0, se.Label.Longitude, 6);
        Assert.Equal(62.0, se.Label.Latitude, 6);
        var ring = Assert.Single(se.Rings);
        Assert.Equal(4, ring.Length);
        Assert.Equal(new GeoPoint(11, 55), ring[0]);
    }

    [Fact]
    public void A_country_without_a_code_is_kept_but_not_found_by_code()
    {
        var map = WorldMap.Parse(Sample);
        Assert.Contains(map.Countries, c => c.Name == "Somaliland");
        Assert.Null(map.Find(""));
    }

    [Theory]
    [InlineData("""{"countries":[{"c":"SE","n":"x","lx":0,"ly":0,"p":[[1,2,3]]}]}""")] // odd number of values
    [InlineData("""{"countries":[{"c":"SE","n":"x","lx":0,"ly":0,"p":[[99999,0,0,0,1,1]]}]}""")] // longitude out of range
    [InlineData("""{"countries":"x"}""")]
    [InlineData("not json")]
    public void Malformed_map_data_is_rejected(string json) =>
        Assert.Throws<InvalidDataException>(() => WorldMap.Parse(json));
}

public class ProjectionTests
{
    [Theory]
    [InlineData(-180, 90, 0, 0)]
    [InlineData(180, -90, 360, 180)]
    [InlineData(0, 0, 180, 90)]
    public void Equirectangular_maps_degrees_to_the_canvas(double lon, double lat, double x, double y)
    {
        var p = MapProjection.Project(new GeoPoint(lon, lat), 360, 180);
        Assert.Equal(x, p.X, 6);
        Assert.Equal(y, p.Y, 6);
    }

    [Fact]
    public void Inverse_returns_the_original_point()
    {
        var g = new GeoPoint(18.07, 59.33);
        var back = MapProjection.Unproject(MapProjection.Project(g, 1000, 500), 1000, 500);
        Assert.Equal(g.Longitude, back.Longitude, 6);
        Assert.Equal(g.Latitude, back.Latitude, 6);
    }
}

public class ClusteringTests
{
    [Fact]
    public void Nearby_points_share_a_cluster_and_far_points_do_not()
    {
        var points = new[]
        {
            new MapItem<string>(new ScreenPoint(10, 10), "a", 1),
            new MapItem<string>(new ScreenPoint(14, 12), "b", 3),
            new MapItem<string>(new ScreenPoint(200, 200), "c", 1),
        };
        var clusters = MapClusterer.Cluster(points, 32);
        Assert.Equal(2, clusters.Count);
        var big = clusters.Single(c => c.Members.Count == 2);
        Assert.Equal(4, big.Weight);
        // Weighted centre: (10*1 + 14*3) / 4 = 13, (10*1 + 12*3) / 4 = 11.5
        Assert.Equal(13, big.Centre.X, 6);
        Assert.Equal(11.5, big.Centre.Y, 6);
    }

    [Fact]
    public void Clustering_is_deterministic_and_keeps_every_point()
    {
        var rng = new Random(7);
        var points = Enumerable.Range(0, 2000).Select(i => new MapItem<int>(new ScreenPoint(rng.NextDouble() * 1000, rng.NextDouble() * 500), i, 1)).ToList();
        var first = MapClusterer.Cluster(points, 40);
        var second = MapClusterer.Cluster(points.AsEnumerable().Reverse(), 40);
        Assert.Equal(2000, first.Sum(c => c.Members.Count));
        Assert.Equal(first.Select(c => (c.Centre, c.Weight)).OrderBy(x => x.Centre.X).ThenBy(x => x.Centre.Y),
                     second.Select(c => (c.Centre, c.Weight)).OrderBy(x => x.Centre.X).ThenBy(x => x.Centre.Y));
    }

    [Fact]
    public void Clusters_are_never_closer_than_the_cell_size_after_merging()
    {
        var rng = new Random(3);
        var points = Enumerable.Range(0, 500).Select(i => new MapItem<int>(new ScreenPoint(rng.NextDouble() * 300, rng.NextDouble() * 300), i, 1)).ToList();
        var clusters = MapClusterer.Cluster(points, 30);
        foreach (var a in clusters)
            foreach (var b in clusters)
                if (!ReferenceEquals(a, b))
                    Assert.True(Distance(a.Centre, b.Centre) >= 30 * 0.5, $"{a.Centre} and {b.Centre} too close");
    }

    private static double Distance(ScreenPoint a, ScreenPoint b) => Math.Sqrt(((a.X - b.X) * (a.X - b.X)) + ((a.Y - b.Y) * (a.Y - b.Y)));
}

public class LocationTests
{
    [Fact]
    public void Description_names_the_source_and_says_it_is_approximate()
    {
        var info = new LocationInfo { CountryCode = "SE", CountryName = "Sweden", City = "Stockholm", Asn = 1299, Organisation = "Arelion", Source = "DB-IP Lite City, December 2026" };
        Assert.Equal("Stockholm, Sweden (SE)", info.Place);
        Assert.Equal("AS1299 Arelion", info.Network);
        Assert.Contains("DB-IP Lite City, December 2026", info.Basis, StringComparison.Ordinal);
        Assert.Contains("approximate", info.Basis, StringComparison.Ordinal);
        Assert.Contains("anycast", info.Basis, StringComparison.Ordinal);
    }

    [Fact]
    public void Missing_parts_say_not_known()
    {
        var info = new LocationInfo { Source = "DB-IP Lite ASN" , Asn = 13335, Organisation = "Cloudflare" };
        Assert.Equal("not known", info.Place);
        Assert.Equal("AS13335 Cloudflare", info.Network);
    }

    [Theory]
    [InlineData("192.168.1.5", AddressScope.LocalNetwork)]
    [InlineData("10.1.2.3", AddressScope.LocalNetwork)]
    [InlineData("fe80::1", AddressScope.LocalNetwork)]
    [InlineData("127.0.0.1", AddressScope.ThisComputer)]
    [InlineData("::1", AddressScope.ThisComputer)]
    [InlineData("224.0.0.251", AddressScope.Multicast)]
    [InlineData("ff02::fb", AddressScope.Multicast)]
    [InlineData("8.8.8.8", AddressScope.Public)]
    [InlineData("::ffff:8.8.8.8", AddressScope.Public)]
    public void Only_public_addresses_are_looked_up(string address, AddressScope scope) =>
        Assert.Equal(scope, LocationInfo.ScopeOf(IPAddress.Parse(address)));
}
