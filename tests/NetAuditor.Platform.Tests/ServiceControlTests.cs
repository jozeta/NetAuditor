using System.Diagnostics;
using NetAuditor.Platform.Pipe;

namespace NetAuditor.Platform.Tests;

/// <summary>
/// The pipe client identifies the installed collector by asking the Service Control Manager for the
/// service's process ID, which a standard user may do. Read-only: query-status rights only.
/// </summary>
public class ServiceControlTests
{
    [Fact]
    public void Reports_the_process_of_a_running_service()
    {
        // The Event Log service always runs on Windows 11, usually in a shared svchost.
        int? pid = CollectorClient.ServiceControl.ProcessId("EventLog");
        Assert.NotNull(pid);
        using var process = Process.GetProcessById(pid.Value);
        Assert.Equal("svchost", process.ProcessName, ignoreCase: true);
    }

    [Fact]
    public void A_missing_service_has_no_process() =>
        Assert.Null(CollectorClient.ServiceControl.ProcessId("NoSuchService-" + Guid.NewGuid().ToString("N")));
}
