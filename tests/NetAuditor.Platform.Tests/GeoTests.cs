using System.IO.Compression;
using System.Net;
using NetAuditor.Platform.Geo;

namespace NetAuditor.Platform.Tests;

public sealed class GeoTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "netauditor-geo-" + Guid.NewGuid().ToString("N"));
    private string GeoDir => Path.Combine(_dir, "geo");

    public GeoTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static Dictionary<string, object> Names(string en) => new() { ["en"] = en };

    private string CityFile()
    {
        string path = Path.Combine(_dir, "dbip-city-lite-2026-12.mmdb");
        new TestMmdbWriter("DBIP-City-Lite")
            .Add("192.0.2.0/24", new Dictionary<string, object>
            {
                ["city"] = new Dictionary<string, object> { ["names"] = Names("Stockholm") },
                ["country"] = new Dictionary<string, object> { ["iso_code"] = "SE", ["names"] = Names("Sweden") },
                ["location"] = new Dictionary<string, object> { ["latitude"] = 59.33, ["longitude"] = 18.07 },
            })
            .Add("2001:db8::/32", new Dictionary<string, object>
            {
                ["country"] = new Dictionary<string, object> { ["iso_code"] = "DE", ["names"] = Names("Germany") },
            })
            .Write(path);
        return path;
    }

    private string AsnFile()
    {
        string path = Path.Combine(_dir, "dbip-asn-lite-2026-12.mmdb");
        new TestMmdbWriter("DBIP-ASN-Lite")
            .Add("192.0.2.0/24", new Dictionary<string, object> { ["autonomous_system_number"] = 64500u, ["autonomous_system_organization"] = "Example Net" })
            .Write(path);
        return path;
    }

    [Fact]
    public void Imported_city_and_asn_files_are_combined_in_one_lookup()
    {
        var city = GeoDatabaseImporter.Import(CityFile(), GeoDir);
        var asn = GeoDatabaseImporter.Import(AsnFile(), GeoDir);
        Assert.Equal(GeoDatabaseKind.City, city.Kind);
        Assert.Equal(GeoDatabaseKind.Asn, asn.Kind);
        Assert.True(city.IsDbIp);
        Assert.Equal(new DateTime(2026, 12, 1), city.BuildDateUtc.Date);

        using var lookup = MmdbLocationLookup.Open(GeoDir);
        Assert.Empty(lookup.Problems);
        Assert.True(lookup.RequiresDbIpAttribution);
        var info = lookup.Lookup(IPAddress.Parse("192.0.2.77"));
        Assert.NotNull(info);
        Assert.Equal("Stockholm, Sweden (SE)", info.Place);
        Assert.Equal("AS64500 Example Net", info.Network);
        Assert.Equal(18.07, info.Point!.Value.Longitude, 6);
        Assert.Contains("DBIP-City-Lite, built 2026-12-01", info.Source, StringComparison.Ordinal);

        // IPv4-mapped form finds the same entry; IPv6 works; addresses not in the file give null.
        Assert.Equal("SE", lookup.Lookup(IPAddress.Parse("::ffff:192.0.2.77"))!.CountryCode);
        Assert.Equal("Germany (DE)", lookup.Lookup(IPAddress.Parse("2001:db8::5"))!.Place);
        Assert.Null(lookup.Lookup(IPAddress.Parse("198.51.100.1")));
    }

    [Fact]
    public void Private_and_loopback_addresses_are_never_looked_up()
    {
        GeoDatabaseImporter.Import(CityFile(), GeoDir);
        using var lookup = MmdbLocationLookup.Open(GeoDir);
        Assert.Null(lookup.Lookup(IPAddress.Parse("192.168.1.1")));
        Assert.Null(lookup.Lookup(IPAddress.Loopback));
    }

    [Fact]
    public void A_gzip_download_is_accepted()
    {
        string gz = Path.Combine(_dir, "dbip-city-lite-2026-12.mmdb.gz");
        using (var input = File.OpenRead(CityFile()))
        using (var output = new GZipStream(File.Create(gz), CompressionLevel.Fastest))
            input.CopyTo(output);
        Assert.Equal(GeoDatabaseKind.City, GeoDatabaseImporter.Import(gz, GeoDir).Kind);
    }

    [Fact]
    public void A_file_that_is_not_a_database_is_rejected_and_nothing_is_stored()
    {
        string bad = Path.Combine(_dir, "bad.mmdb");
        File.WriteAllBytes(bad, new byte[4096]);
        Assert.Throws<InvalidDataException>(() => GeoDatabaseImporter.Import(bad, GeoDir));
        Assert.Empty(Directory.GetFiles(GeoDir));
    }

    [Fact]
    public void A_damaged_gzip_is_rejected()
    {
        string bad = Path.Combine(_dir, "bad.mmdb.gz");
        File.WriteAllBytes(bad, [0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6]);
        Assert.Throws<InvalidDataException>(() => GeoDatabaseImporter.Import(bad, GeoDir));
        Assert.Empty(Directory.GetFiles(GeoDir));
    }

    [Fact]
    public void A_database_of_another_kind_is_rejected()
    {
        string other = Path.Combine(_dir, "other.mmdb");
        new TestMmdbWriter("Anonymous-IP").Add("192.0.2.0/24", new Dictionary<string, object> { ["x"] = "y" }).Write(other);
        Assert.Throws<InvalidDataException>(() => GeoDatabaseImporter.Import(other, GeoDir));
    }

    [Fact]
    public void No_imported_files_means_no_lookups()
    {
        using var lookup = MmdbLocationLookup.Open(GeoDir);
        Assert.Null(lookup.Description);
        Assert.Null(lookup.Lookup(IPAddress.Parse("8.8.8.8")));
    }

    /// <summary>Opt-in check against the real DB-IP Lite downloads: set NETAUDITOR_DBIP_DIR to a folder with the .mmdb.gz files.</summary>
    [Fact]
    public void Real_DB_IP_Lite_files_import_and_answer()
    {
        string? dir = Environment.GetEnvironmentVariable("NETAUDITOR_DBIP_DIR");
        if (string.IsNullOrEmpty(dir)) Assert.Skip("NETAUDITOR_DBIP_DIR is not set.");
        var watch = System.Diagnostics.Stopwatch.StartNew();
        foreach (var file in Directory.GetFiles(dir, "dbip-*-lite-*.mmdb*")) GeoDatabaseImporter.Import(file, GeoDir);
        long importMs = watch.ElapsedMilliseconds;
        using var lookup = MmdbLocationLookup.Open(GeoDir);
        Assert.Empty(lookup.Problems);
        Assert.True(lookup.RequiresDbIpAttribution);
        var google = lookup.Lookup(IPAddress.Parse("8.8.8.8"));
        Assert.NotNull(google);
        Assert.Equal(15169, google.Asn);
        Assert.NotNull(google.CountryCode);
        Assert.NotNull(google.Point);
        watch.Restart();
        var rng = new Random(1);
        int found = 0;
        for (int i = 0; i < 100_000; i++)
            if (lookup.Lookup(new IPAddress((uint)rng.Next())) is not null) found++;
        File.WriteAllText(Path.Combine(dir, "last-run.txt"), $"import {importMs} ms; 100,000 lookups {watch.ElapsedMilliseconds} ms ({found} found); 8.8.8.8 = {google.Place}, {google.Network}; {lookup.Description}");
    }
}
