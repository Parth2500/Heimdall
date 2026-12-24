using Heimdall.Api.Administration;

namespace Heimdall.UnitTests.Api;

/// <summary>The arguments of the admin command line (#186).</summary>
public class AdminCommandLineTests
{
    private static CommandArguments Parse(params string[] args) =>
        CommandArguments.Parse(["command", .. args], 2, ["--scope", "--name"], ["--no-consent"]);

    [Fact]
    public void Values_options_and_flags_can_come_in_any_order()
    {
        var arguments = Parse("--scope", "openid", "acme.example", "--no-consent", "web-app", "--scope", "email", "--name", "Web app");

        Assert.Equal("acme.example", arguments[0]);
        Assert.Equal("web-app", arguments[1]);
        Assert.Equal(["openid", "email"], arguments.All("--scope"));
        Assert.Equal("Web app", arguments.Required("--name"));
        Assert.True(arguments.Has("--no-consent"));
    }

    [Fact]
    public void Missing_options_are_empty_or_an_error()
    {
        var arguments = Parse("acme.example", "web-app");

        Assert.Empty(arguments.All("--scope"));
        Assert.Null(arguments.Single("--name"));
        Assert.False(arguments.Has("--no-consent"));
        Assert.Throws<UsageException>(() => arguments.Required("--name"));
    }

    [Theory]
    [InlineData("acme.example")]
    [InlineData("acme.example", "web-app", "extra")]
    [InlineData("acme.example", "web-app", "--require-dpopp")]
    [InlineData("acme.example", "web-app", "--name")]
    [InlineData("acme.example", "web-app", "--name", "--no-consent")]
    public void Arguments_that_do_not_fit_are_refused(params string[] args) =>
        Assert.Throws<UsageException>(() => Parse(args));

    [Fact]
    public void An_option_that_may_appear_once_is_refused_twice() =>
        Assert.Throws<UsageException>(() => Parse("acme.example", "web-app", "--name", "A", "--name", "B").Single("--name"));

    [Theory]
    [InlineData("creat-tenant", true)]
    [InlineData("help", true)]
    [InlineData("create-tenant", false)]
    [InlineData("seed-dev", false)]
    [InlineData("remove-key", false)]
    [InlineData("--environment=Development", false)]
    [InlineData("/urls", false)]
    [InlineData("urls=http://localhost:5000", false)]
    public void A_mistyped_command_is_unknown_but_a_setting_is_not(string name, bool unknown) =>
        Assert.Equal(unknown, AdminCommands.IsUnknownCommand(name));
}
