using System.Security.AccessControl;
using System.Security.Principal;

namespace NetAuditor.RuleHelper;

/// <summary>
/// Prepares the folders RuleHelper writes to. They hold backups, the scripts it runs and the change
/// records, so another user must never be able to replace anything in them: owner SYSTEM or
/// Administrators, no reparse points, an explicit protected ACL.
/// </summary>
internal static class AdminFolders
{
    private static readonly SecurityIdentifier SystemSid = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier AdminsSid = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier UsersSid = new(WellKnownSidType.BuiltinUsersSid, null);

    /// <summary>Creates or re-secures the folder. <paramref name="usersRead"/> lets standard users read (change records only).</summary>
    /// <exception cref="UnauthorizedAccessException">The folder exists but is a link or is owned by someone else.</exception>
    public static string Ensure(string path, bool usersRead = false)
    {
        string parent = Path.GetDirectoryName(path)!;
        if (!string.Equals(parent, Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), StringComparison.OrdinalIgnoreCase))
            Ensure(parent);

        var info = new DirectoryInfo(path);
        var security = Acl(usersRead);
        if (!info.Exists)
        {
            info.Create(security);
            info.Refresh();
        }
        if (info.Attributes.HasFlag(FileAttributes.ReparsePoint))
            throw new UnauthorizedAccessException($"{path} is a link, not a folder. Remove it and try again.");
        var owner = info.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (owner is null || !(owner.Equals(SystemSid) || owner.Equals(AdminsSid)))
            throw new UnauthorizedAccessException($"{path} is owned by {owner?.Value ?? "an unknown account"}, not by SYSTEM or Administrators. Another account may have prepared it; remove it and try again.");
        info.SetAccessControl(security);
        return path;
    }

    private static DirectorySecurity Acl(bool usersRead)
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        foreach (var sid in new[] { SystemSid, AdminsSid })
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        if (usersRead)
            security.AddAccessRule(new FileSystemAccessRule(UsersSid, FileSystemRights.ReadAndExecute, inherit, PropagationFlags.None, AccessControlType.Allow));
        security.SetOwner(AdminsSid);
        return security;
    }
}
