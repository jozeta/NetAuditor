using System;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace NetAuditor.Setup;

/// <summary>
/// The command the elevated Windows PowerShell runs. Setup never elevates itself: it lies in Downloads, where a
/// library or .config file placed beside it would be loaded with administrator rights. PowerShell comes from System32
/// and reads one thing the user can write: the package. It copies that to a new folder under Program Files, where only
/// administrators can write, and goes on only if the copy has the expected SHA-256.
/// </summary>
internal static class InstallCommand
{
    public const string ProgramFiles = "[Environment]::GetFolderPath('ProgramFiles')";

    /// <summary>
    /// Variables that steer .NET Framework, and so Windows PowerShell, before any script runs: a profiler, for example,
    /// is a library it loads. CORECLR_ and DOTNET_ are for the newer .NET, which PowerShell 5.1 does not use.
    /// </summary>
    public static bool ControlsRuntime(string variable) =>
        variable.StartsWith("COR_", StringComparison.OrdinalIgnoreCase) || variable.StartsWith("COMPLUS_", StringComparison.OrdinalIgnoreCase);

    /// <summary>One line without double quotes, so it is a single argument. Exit code 0 = installed.</summary>
    public static string Build(string product, string packageZip, string sha256, string userSid)
    {
        if (!Regex.IsMatch(product, @"\A[A-Za-z]+\z")) throw new ArgumentException("Not a product name.", nameof(product));
        if (!Regex.IsMatch(sha256, @"\A[0-9A-F]{64}\z")) throw new ArgumentException("Not a SHA-256.", nameof(sha256));
        if (!Regex.IsMatch(userSid, @"\AS-1-(5-21|12-1)-[0-9-]+\z")) throw new ArgumentException("Not a user account.", nameof(userSid));
        // Base64: a path can hold any quote, and nothing in base64 has a meaning inside a PowerShell string.
        string source = Convert.ToBase64String(Encoding.UTF8.GetBytes(Path.GetFullPath(packageZip)));
        return string.Join(" ",
            "$ErrorActionPreference = 'Stop';",
            // Only .NET calls until Install.ps1, which pins its own modules: nothing loads from the user's module path.
            "$PSModuleAutoLoadingPreference = 'None';",
            "foreach ($v in @([Environment]::GetEnvironmentVariables().Keys)) { if ($v -match '^(COR_|CORECLR_|COMPLUS_|DOTNET_)') { [Environment]::SetEnvironmentVariable($v, $null) } };",
            $"$source = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{source}'));",
            $"$folder = [IO.Path]::Combine({ProgramFiles}, '{product}-setup-' + [Guid]::NewGuid().ToString('N'));",
            "$code = 1;",
            "try {",
            "[void][IO.Directory]::CreateDirectory($folder);",
            "$zip = [IO.Path]::Combine($folder, 'package.zip');",
            "[IO.File]::Copy($source, $zip);",
            "$stream = [IO.File]::OpenRead($zip);",
            "try { $hash = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($stream)).Replace('-', '') } finally { $stream.Dispose() };",
            $"if ($hash -cne '{sha256}') {{ throw 'The package changed while it was being copied. Nothing was installed.' }};",
            "[void][Reflection.Assembly]::Load('System.IO.Compression.FileSystem, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089');",
            "$package = [IO.Path]::Combine($folder, 'package');",
            "[IO.Compression.ZipFile]::ExtractToDirectory($zip, $package);",
            $"& ([IO.Path]::Combine($package, 'Install.ps1')) -AllowedUser '{userSid}';",
            "$code = 0",
            "} catch { [Console]::WriteLine(); [Console]::WriteLine('The installation did not finish: ' + $_.Exception.Message) }",
            "finally { if ([IO.Directory]::Exists($folder)) { try { [IO.Directory]::Delete($folder, $true) } catch { [Console]::WriteLine('This folder could not be removed: ' + $folder) } } };",
            "if ($code -ne 0) { [Console]::WriteLine('Press Enter to close this window.'); [void][Console]::ReadLine() };",
            "exit $code");
    }
}
