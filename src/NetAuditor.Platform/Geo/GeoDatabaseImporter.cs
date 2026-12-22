using System.IO.Compression;
using MaxMind.Db;

namespace NetAuditor.Platform.Geo;

/// <summary>
/// Copies a location database the user chose into the app's data folder, after checking it.
/// Accepts .mmdb and gzip-compressed .mmdb.gz (as DB-IP publishes them). Nothing is downloaded.
/// </summary>
public static class GeoDatabaseImporter
{
    /// <summary>Largest database accepted after decompression. DB-IP City Lite is about 130 MB.</summary>
    public const long MaxBytes = 1L << 30;

    public static string FileName(GeoDatabaseKind kind) => kind switch
    {
        GeoDatabaseKind.City => "city.mmdb",
        GeoDatabaseKind.Country => "country.mmdb",
        _ => "asn.mmdb",
    };

    /// <summary>
    /// Checks <paramref name="sourcePath"/> and stores it in <paramref name="directory"/> under its kind's name,
    /// replacing an earlier import of the same kind. Any open <see cref="MmdbLocationLookup"/> on that
    /// directory must be disposed first.
    /// </summary>
    /// <exception cref="InvalidDataException">The file is not a usable location database.</exception>
    public static GeoDatabaseInfo Import(string sourcePath, string directory)
    {
        Directory.CreateDirectory(directory);
        string staging = Path.Combine(directory, $"import-{Guid.NewGuid():N}.tmp");
        try
        {
            CopyLimited(sourcePath, staging);
            GeoDatabaseKind kind;
            using (var reader = OpenChecked(staging))
                kind = KindOf(reader.Metadata.DatabaseType);
            string target = Path.Combine(directory, FileName(kind));
            File.Move(staging, target, overwrite: true);
            // A city file includes everything a country file has; drop an older country file to avoid confusion.
            if (kind == GeoDatabaseKind.City) File.Delete(Path.Combine(directory, FileName(GeoDatabaseKind.Country)));
            using var final = new Reader(target, FileAccessMode.MemoryMapped);
            return MmdbLocationLookup.Describe(kind, target, final);
        }
        finally
        {
            if (File.Exists(staging)) File.Delete(staging);
        }
    }

    /// <summary>Removes every imported database from <paramref name="directory"/>.</summary>
    public static void RemoveAll(string directory)
    {
        foreach (var kind in Enum.GetValues<GeoDatabaseKind>())
        {
            string path = Path.Combine(directory, FileName(kind));
            if (File.Exists(path)) File.Delete(path);
        }
    }

    internal static GeoDatabaseKind KindOf(string databaseType)
    {
        if (databaseType.Contains("ASN", StringComparison.OrdinalIgnoreCase)) return GeoDatabaseKind.Asn;
        if (databaseType.Contains("City", StringComparison.OrdinalIgnoreCase)) return GeoDatabaseKind.City;
        if (databaseType.Contains("Country", StringComparison.OrdinalIgnoreCase)) return GeoDatabaseKind.Country;
        throw new InvalidDataException($"The database type \"{Clip(databaseType)}\" is not a city, country or ASN database.");
    }

    private static Reader OpenChecked(string path)
    {
        try
        {
            var reader = new Reader(path, FileAccessMode.MemoryMapped);
            try
            {
                // A test lookup walks the tree and decodes a record, which catches most damage early.
                reader.Find<Dictionary<string, object>>(System.Net.IPAddress.Parse("1.1.1.1"));
                return reader;
            }
            catch
            {
                reader.Dispose();
                throw;
            }
        }
        catch (Exception ex) when (ex is InvalidDatabaseException or DeserializationException or InvalidCastException or ArgumentException)
        {
            throw new InvalidDataException("The file is not a readable MMDB database: " + ex.Message, ex);
        }
    }

    private static void CopyLimited(string sourcePath, string target)
    {
        using var input = File.OpenRead(sourcePath);
        Span<byte> magic = stackalloc byte[2];
        int read = input.ReadAtLeast(magic, 2, throwOnEndOfStream: false);
        input.Position = 0;
        bool gzip = read == 2 && magic[0] == 0x1F && magic[1] == 0x8B;
        using Stream source = gzip ? new GZipStream(input, CompressionMode.Decompress) : input;
        using var output = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        var buffer = new byte[1 << 16];
        long total = 0;
        try
        {
            int n;
            while ((n = source.Read(buffer)) > 0)
            {
                total += n;
                if (total > MaxBytes) throw new InvalidDataException($"The database is larger than {MaxBytes >> 20} MB after decompression.");
                output.Write(buffer, 0, n);
            }
        }
        catch (InvalidDataException) { throw; }
        catch (Exception ex) when (ex is IOException && gzip)
        {
            throw new InvalidDataException("The compressed file is damaged: " + ex.Message, ex);
        }
    }

    private static string Clip(string s) => s.Length <= 80 ? s : s[..80] + "…";
}
