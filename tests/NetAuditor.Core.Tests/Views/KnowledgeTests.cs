using NetAuditor.Core.Views;

namespace NetAuditor.Core.Tests.Views;

public class KnowledgeTests
{
    private const string Json = """
        {
          "version": 1,
          "programs": [
            { "file": "chrome.exe", "publisher": "Google LLC", "what": "Google Chrome web browser.", "ifBlocked": "Web browsing in Chrome stops." },
            { "file": "svchost.exe", "service": "wuauserv", "what": "Windows Update service.", "ifBlocked": "Windows stops receiving updates." }
          ],
          "destinations": [
            { "hostSuffix": "windowsupdate.com", "what": "Windows Update download servers." },
            { "hostSuffix": "googleapis.com", "what": "Google APIs (used by many Google products)." }
          ]
        }
        """;

    [Fact]
    public void Program_entries_match_on_file_and_where_given_publisher_and_service()
    {
        var kb = KnowledgeBase.Load(Json);
        var chrome = kb.ExplainProgram(@"C:\Program Files\Google\Chrome\Application\chrome.exe", publisher: "Google LLC", signatureStatus: "Valid", service: null, pathVerified: true);
        Assert.Equal("Google Chrome web browser.", chrome.What);
        Assert.Contains("knowledge file", chrome.Basis, StringComparison.Ordinal);
        Assert.Contains("publisher", chrome.Basis, StringComparison.Ordinal);

        // Same file name, other publisher: not this program.
        var fake = kb.ExplainProgram(@"C:\Users\a\Downloads\chrome.exe", publisher: "Someone Else", signatureStatus: "Valid", service: null, pathVerified: true);
        Assert.Equal(KnowledgeBase.NotKnown, fake.What);

        Assert.Equal("Windows Update service.", kb.ExplainProgram(@"C:\Windows\System32\svchost.exe", "Microsoft Windows", "Valid", "wuauserv", pathVerified: true).What);
        Assert.Equal(KnowledgeBase.NotKnown, kb.ExplainProgram(@"C:\Windows\System32\svchost.exe", "Microsoft Windows", "Valid", "Dnscache", pathVerified: true).What);
    }

    [Fact]
    public void Publisher_counts_only_with_a_valid_signature_on_a_verified_path()
    {
        var kb = KnowledgeBase.Load(Json);
        Assert.Equal(KnowledgeBase.NotKnown, kb.ExplainProgram(@"C:\x\chrome.exe", publisher: null, signatureStatus: "NotSigned", service: null, pathVerified: true).What);
        // A forged or broken signature can carry any publisher name.
        Assert.Equal(KnowledgeBase.NotKnown, kb.ExplainProgram(@"C:\x\chrome.exe", "Google LLC", "HashMismatch", null, pathVerified: true).What);
        Assert.Equal(KnowledgeBase.NotKnown, kb.ExplainProgram(@"C:\x\chrome.exe", "Google LLC", null, null, pathVerified: true).What);
        Assert.Equal(KnowledgeBase.NotKnown, kb.ExplainProgram(@"C:\x\chrome.exe", "Google LLC", "Valid", null, pathVerified: false).What);
    }

    [Fact]
    public void Pseudo_process_entries_never_match_a_file_with_that_name()
    {
        var kb = KnowledgeBase.Load("""{ "version": 1, "programs": [ { "file": "System", "exactPath": true, "what": "Kernel." } ] }""");
        Assert.Equal("Kernel.", kb.ExplainProgram("System", null, null, null, pathVerified: true).What);
        Assert.Equal(KnowledgeBase.NotKnown, kb.ExplainProgram(@"C:\Users\a\Downloads\System", null, null, null, pathVerified: true).What);
        // An unverified (event-only) path proves nothing, not even "System".
        Assert.Equal(KnowledgeBase.NotKnown, kb.ExplainProgram("System", null, null, null, pathVerified: false).What);
    }

    [Fact]
    public void Destination_suffix_matches_on_label_boundaries_only()
    {
        var kb = KnowledgeBase.Load(Json);
        Assert.Equal("Windows Update download servers.", kb.ExplainDestination("download.windowsupdate.com").What);
        Assert.Equal("Windows Update download servers.", kb.ExplainDestination("windowsupdate.com").What);
        Assert.Equal(KnowledgeBase.NotKnown, kb.ExplainDestination("evilwindowsupdate.com").What);
        Assert.Equal(KnowledgeBase.NotKnown, kb.ExplainDestination(null).What);
    }

    [Fact]
    public void Invalid_file_is_reported_not_ignored()
    {
        Assert.Throws<FormatException>(() => KnowledgeBase.Load("{ not json"));
        Assert.Throws<FormatException>(() => KnowledgeBase.Load("""{ "version": 99, "programs": [] }"""));
    }

    [Fact]
    public void The_shipped_knowledge_file_loads()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "knowledge.json");
        Assert.True(File.Exists(path), path);
        var kb = KnowledgeBase.Load(File.ReadAllText(path));
        Assert.True(kb.ProgramCount > 10);
    }
}
