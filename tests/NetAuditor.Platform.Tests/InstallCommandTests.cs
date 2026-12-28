using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using NetAuditor.Core;
using NetAuditor.Setup;

namespace NetAuditor.Platform.Tests;

/// <summary>
/// Runs the setup program's command in Windows PowerShell, unelevated, with a temporary folder in place of Program
/// Files and a package whose Install.ps1 only writes down what it was given. Installs nothing.
/// </summary>
public sealed class InstallCommandTests : IDisposable
{
    private const string Sid = "S-1-5-21-1-2-3-1001";
    // Both kinds of apostrophe end a PowerShell string.
    private readonly string _dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"o'b\u2019 {Guid.NewGuid():N}")).FullName;
    private string Target => Path.Combine(_dir, "pf");
    private string Zip => Path.Combine(_dir, "p.zip");
    private string Result => Path.Combine(_dir, "result.txt");

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private string Package(string install)
    {
        using (var zip = ZipFile.Open(Zip, ZipArchiveMode.Create))
        using (var w = new StreamWriter(zip.CreateEntry("Install.ps1").Open(), new UTF8Encoding(true))) w.Write(install);
        return Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(Zip)));
    }

    private (int Exit, string Output) Run(string hash)
    {
        Directory.CreateDirectory(Target);
        string encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(Target));
        string command = InstallCommand.Build(ProductInfo.Name, Zip, hash, Sid);
        Assert.DoesNotContain('"', command);
        Assert.Contains(InstallCommand.ProgramFiles, command, StringComparison.Ordinal);
        command = command.Replace(InstallCommand.ProgramFiles, $"[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{encoded}'))", StringComparison.Ordinal);
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"), $"-NoLogo -NoProfile -ExecutionPolicy Bypass -Command \"{command}\"")
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true, WorkingDirectory = Environment.SystemDirectory,
        };
        psi.Environment["DOTNET_STARTUP_HOOKS"] = "x";
        using var process = Process.Start(psi)!;
        process.StandardInput.Close();
        string output = process.StandardOutput.ReadToEnd();
        Assert.True(process.WaitForExit(30_000));
        Assert.Empty(Directory.GetFileSystemEntries(Target)); // nothing is left behind, whatever happened
        return (process.ExitCode, output);
    }

    private const string Recorder = "param([string]$AllowedUser) [IO.File]::WriteAllText([IO.Path]::Combine([IO.Path]::GetDirectoryName([IO.Path]::GetDirectoryName([IO.Path]::GetDirectoryName($PSScriptRoot))), 'result.txt'), $AllowedUser + '|' + $env:DOTNET_STARTUP_HOOKS)";

    [Fact]
    public void The_package_is_checked_unpacked_and_installed_for_the_given_user()
    {
        var (exit, output) = Run(Package(Recorder));
        Assert.True(exit == 0, output);
        Assert.Equal(Sid + "|", File.ReadAllText(Result));
    }

    [Fact]
    public void A_package_that_changed_is_not_run()
    {
        Package(Recorder);
        var (exit, output) = Run(new string('A', 64));
        Assert.Equal(1, exit);
        Assert.Contains("The package changed", output, StringComparison.Ordinal);
        Assert.False(File.Exists(Result));
    }

    [Fact]
    public void A_failed_installation_is_reported()
    {
        var (exit, output) = Run(Package("throw 'It is already installed.'"));
        Assert.Equal(1, exit);
        Assert.Contains("It is already installed.", output, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("COR_PROFILER", true)]
    [InlineData("cor_profiler_path_arm64", true)]
    [InlineData("COMPlus_AltJitName", true)]
    [InlineData("DOTNET_ROOT", false)]
    [InlineData("CORPORATE", false)]
    public void Variables_that_steer_Windows_PowerShell_are_recognised(string name, bool expected) => Assert.Equal(expected, InstallCommand.ControlsRuntime(name));

    [Theory]
    [InlineData("Net'Auditor", Sid)]
    [InlineData("NetAuditor", "S-1-5-18")]
    [InlineData("NetAuditor", "S-1-5-21-1'; x")]
    public void Anything_else_is_refused(string product, string sid) =>
        Assert.Throws<ArgumentException>(() => InstallCommand.Build(product, Zip, new string('A', 64), sid));
}
