using NetAuditor.Core.CommandLine;

namespace NetAuditor.Core.Tests;

public class CommandLineTests
{
    private static readonly Dictionary<string, CommandOptions> Commands = new() { ["rules"] = new(["enabled"], ["origin", "since"]), ["status"] = new([], []) };
    private static ParsedCommandLine Parse(params string[] args) => CommandLineParser.Parse(args, Commands, new(["json"], ["pipe"]));

    [Fact]
    public void Options_are_read_in_both_forms()
    {
        var p = Parse("rules", "--origin", "Local", "--enabled", "--since=30d", "--json");
        Assert.Null(p.Error);
        Assert.Equal(("rules", "Local", "true", "30d", "true"), (p.Command, p.Options["origin"], p.Options["enabled"], p.Options["since"], p.Options["json"]));
        Assert.Equal("-1", Parse("rules", "--origin", "-1").Options["origin"]);
    }

    [Theory]
    [InlineData("rules", "--orgin", "Local")]
    [InlineData("rules", "Local")]
    [InlineData("rules", "--origin")]
    [InlineData("rules", "--origin", "--enabled")]
    [InlineData("rules", "--origin=")]
    [InlineData("rules", "--enabled=no")]
    [InlineData("rules", "--enabled", "no")]
    [InlineData("rules", "--json", "--json")]
    [InlineData("status", "--origin", "Local")]
    [InlineData("nonsense")]
    public void What_is_not_understood_is_refused(params string[] args) => Assert.NotNull(Parse(args).Error);

    [Fact]
    public void Help_is_not_an_error()
    {
        Assert.Equal(("help", null), (Parse().Command, Parse().Error));
        Assert.Equal(("help", null), (Parse("rules", "--help").Command, Parse("rules", "--help").Error));
    }
}
