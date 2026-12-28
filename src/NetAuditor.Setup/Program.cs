using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Threading.Tasks;
using System.Windows.Forms;
using NetAuditor.Core;

namespace NetAuditor.Setup;

/// <summary>
/// Command line: none = the window; "--try" = run the app on made-up data.
/// It holds no installation logic of its own: Install.ps1 in the package does the work and says what it changes.
/// </summary>
internal static class Program
{
    private const string Title = ProductInfo.Name + " Setup";

    [STAThread]
    private static int Main(string[] args)
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        try
        {
            if (args.Length == 1 && args[0] == "--try") { TryOut(); return 0; }
            if (args.Length != 0) throw new InvalidOperationException("Unknown option. Start the program without options.");
            using var form = new SetupForm();
            Application.Run(form);
            return 0;
        }
        catch (Exception e) when (e is InvalidOperationException or IOException or UnauthorizedAccessException or InvalidDataException or Win32Exception)
        {
            MessageBox.Show(e.Message, Title, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 2;
        }
    }

    /// <summary>Unpacks the app to a new folder of the user, runs it on made-up data and removes the folder afterwards.</summary>
    internal static void TryOut()
    {
        string folder = Path.Combine(Path.GetTempPath(), $"{ProductInfo.Name}-try-{Guid.NewGuid():N}");
        try
        {
            Unpack(folder, "App/");
            string app = Path.Combine(folder, "App");
            using var process = Process.Start(new ProcessStartInfo(Path.Combine(app, ProductInfo.Name + ".exe"), "--synthetic 50000") { UseShellExecute = false, WorkingDirectory = app })
                ?? throw new InvalidOperationException("The app did not start.");
            process.WaitForExit();
        }
        finally { Remove(folder); }
    }

    /// <summary>Hands the package to an elevated Windows PowerShell; see <see cref="InstallCommand"/>.</summary>
    internal static int StartInstall()
    {
        // An elevated process gets its variables from the user's and the computer's settings, not from this process.
        foreach (var target in new[] { EnvironmentVariableTarget.Process, EnvironmentVariableTarget.User, EnvironmentVariableTarget.Machine })
            foreach (string name in Environment.GetEnvironmentVariables(target).Keys)
                if (InstallCommand.ControlsRuntime(name))
                    throw new InvalidOperationException($"The environment variable {name} is set. It can make Windows PowerShell load another program's library with administrator rights. Remove it and start Setup again.");
        using var identity = WindowsIdentity.GetCurrent();
        string file = Path.Combine(Path.GetTempPath(), $"{ProductInfo.Name}-package-{Guid.NewGuid():N}.zip");
        try
        {
            string hash;
            using (var package = OpenPackage())
            {
                using var sha = SHA256.Create();
                hash = BitConverter.ToString(sha.ComputeHash(package)).Replace("-", "");
                package.Position = 0;
                using var copy = new FileStream(file, FileMode.CreateNew, FileAccess.Write);
                package.CopyTo(copy);
            }
            // The user's own SID: with another account's password in the prompt, "the current user" would be that account.
            string command = InstallCommand.Build(ProductInfo.Name, file, hash, identity.User!.Value);
            var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
                $"-NoLogo -NoProfile -ExecutionPolicy Bypass -Command \"{command}\"") { UseShellExecute = true, Verb = "runas", WorkingDirectory = Environment.SystemDirectory };
            using var process = Process.Start(psi) ?? throw new InvalidOperationException("Windows PowerShell did not start.");
            process.WaitForExit();
            return process.ExitCode;
        }
        catch (Win32Exception e) when (e.NativeErrorCode == 1223) { return NotPermitted; }
        finally { File.Delete(file); }
    }

    internal const int NotPermitted = -1;

    private static Stream OpenPackage() => typeof(Program).Assembly.GetManifestResourceStream("package.zip")
        ?? throw new InvalidOperationException("This copy of Setup carries no package. Download it again.");

    /// <summary>Unpacks the entries under <paramref name="prefix"/> into a folder that must not exist yet.</summary>
    private static void Unpack(string folder, string prefix)
    {
        using var stream = OpenPackage();
        using var zip = new ZipArchive(stream, ZipArchiveMode.Read);
        if (Directory.Exists(folder)) throw new IOException("The temporary folder exists already.");
        string root = Directory.CreateDirectory(folder).FullName + Path.DirectorySeparatorChar;
        foreach (var entry in zip.Entries)
        {
            if (entry.Name.Length == 0 || !entry.FullName.StartsWith(prefix, StringComparison.Ordinal)) continue;
            string target = Path.GetFullPath(Path.Combine(root, entry.FullName));
            if (!target.StartsWith(root, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("The package is damaged.");
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            entry.ExtractToFile(target);
        }
    }

    private static void Remove(string folder)
    {
        try { if (Directory.Exists(folder)) Directory.Delete(folder, recursive: true); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            MessageBox.Show($"The temporary folder {folder} could not be removed: {e.Message}\n\nYou can delete it yourself.", Title, MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }
}

internal sealed class SetupForm : Form
{
    private readonly Button _install = new() { Text = "&Install…", AutoSize = true, Padding = new Padding(12, 4, 12, 4) };
    private readonly Button _try = new() { Text = "&Try it with made-up data", AutoSize = true, Padding = new Padding(12, 4, 12, 4) };
    private readonly Label _status = new() { AutoSize = true, MaximumSize = new Size(560, 0), Margin = new Padding(3, 12, 3, 3) };

    public SetupForm()
    {
        Text = $"{ProductInfo.Name} Setup";
        Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        Font = new Font("Segoe UI", 10f);
        AutoScaleMode = AutoScaleMode.Dpi;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        var layout = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false, Padding = new Padding(20) };
        layout.Controls.Add(new Label { Text = ProductInfo.Name, Font = new Font("Segoe UI Semibold", 18f), AutoSize = true });
        layout.Controls.Add(new Label
        {
            AutoSize = true, MaximumSize = new Size(560, 0), Margin = new Padding(3, 8, 3, 12),
            Text = "Shows which programs use the network and what Windows Firewall does about it.\n\n"
                + "Install opens Windows PowerShell with administrator permission, which:\n"
                + $"  •  copies the program to Program Files\\{ProductInfo.Name}\n"
                + "  •  starts a service that observes network activity and keeps the history on this computer\n"
                + "  •  lets your account read that history, and adds a Start menu shortcut\n\n"
                + "It does not change the firewall. Nothing is sent from this computer.\n\n"
                + "Or try the app first: that installs nothing, needs no permission and shows made-up data only.",
        });
        var buttons = new FlowLayoutPanel { AutoSize = true };
        buttons.Controls.Add(_install);
        buttons.Controls.Add(_try);
        layout.Controls.Add(buttons);
        layout.Controls.Add(_status);
        Controls.Add(layout);
        _install.Click += async (_, _) => await RunAsync("Installing. This can take a minute…", () => Program.StartInstall() switch
        {
            0 => $"Installed. Start {ProductInfo.Name} from the Start menu. You can close this window.", Program.NotPermitted => "Permission was not given. Nothing was changed.", _ => "The installation did not finish.",
        });
        _try.Click += async (_, _) => await RunAsync("Unpacking and starting the app. Its files are removed when you close it.", () => { Program.TryOut(); return "Closed. Its files were removed."; });
    }

    private async Task RunAsync(string message, Func<string> work)
    {
        _install.Enabled = _try.Enabled = false;
        _status.Text = message;
        try { _status.Text = await Task.Run(work); }
        catch (Exception e) when (e is InvalidOperationException or IOException or UnauthorizedAccessException or InvalidDataException or Win32Exception) { _status.Text = e.Message; }
        finally { _install.Enabled = _try.Enabled = true; }
    }

    /// <summary>Closing now would leave the unpacked files behind.</summary>
    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (!_install.Enabled && e.CloseReason == CloseReason.UserClosing) { e.Cancel = true; _status.Text = "Wait until this has finished, or close the app first."; }
        base.OnFormClosing(e);
    }
}
