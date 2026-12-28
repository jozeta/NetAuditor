using NetAuditor.Core.Planning;

namespace NetAuditor.Platform.Firewall;

/// <summary>The standard folders of this computer, from Windows itself: environment variables can be changed by the user.</summary>
public static class SystemFolders
{
    public static MachineFolders Current { get; } = MachineFolders.From(name => name switch
    {
        "SystemRoot" => Folder(Environment.SpecialFolder.Windows),
        "ProgramFiles" => Folder(Environment.SpecialFolder.ProgramFiles),
        "ProgramFiles(x86)" => Folder(Environment.SpecialFolder.ProgramFilesX86),
        "ProgramData" => Folder(Environment.SpecialFolder.CommonApplicationData),
        _ => null,
    });

    private static string Folder(Environment.SpecialFolder folder) => Environment.GetFolderPath(folder);
}
