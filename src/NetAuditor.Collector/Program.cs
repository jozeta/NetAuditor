using NetAuditor.Collector;
using NetAuditor.Collector.Pipe;
using NetAuditor.Collector.Storage;
using NetAuditor.Core;

// NetAuditor collector: runs as a Windows service (or as a console app for development).
// It observes network activity and reads configuration. It contains no code that changes the firewall.
var builder = Host.CreateApplicationBuilder(args);

builder.Services.AddWindowsService(o => o.ServiceName = ProductInfo.CollectorServiceName);
builder.Services.Configure<CollectorOptions>(builder.Configuration.GetSection("Collector"));
// Decide the database location once, before any component opens it, so the collector and the
// pipe always use the same (secured) file.
builder.Services.PostConfigure<CollectorOptions>(o =>
{
    if (!o.SecureDataDirectory) return;
    o.DatabasePath = HistoryStore.ResolveSecureDatabasePath(o.DatabasePath, out var warning);
    o.DataDirectoryWarning = warning;
});
builder.Services.AddSingleton<CollectorState>();
builder.Services.AddHostedService<CollectorWorker>();
builder.Services.AddHostedService<PipeServer>();

// Event Log in service mode, console when run interactively. No file logs containing traffic data.
builder.Logging.AddEventLog(s => s.SourceName = ProductInfo.CollectorServiceName);

await builder.Build().RunAsync();
