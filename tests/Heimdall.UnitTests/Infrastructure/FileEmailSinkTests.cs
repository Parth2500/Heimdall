using Heimdall.Application.Email;
using Heimdall.Infrastructure.Email;
using Microsoft.Extensions.Options;

namespace Heimdall.UnitTests.Infrastructure;

public sealed class FileEmailSinkTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "heimdall-sink-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(_directory))
        {
            Directory.Delete(_directory, recursive: true);
        }
    }

    [Fact]
    public async Task Each_email_is_one_file_and_no_recipient_is_in_the_file_name()
    {
        var options = Options.Create(new EmailOptions { SinkDirectory = _directory, FromAddress = "no-reply@acme.localhost" });
        var sink = new FileEmailSink(options, TimeProvider.System);

        await sink.SendAsync(new EmailMessage("alice@example.com", "Your sign-up code", "Your code is 123456."), CancellationToken.None);
        await sink.SendAsync(new EmailMessage("alice@example.com", "Your sign-up code", "Your code is 654321."), CancellationToken.None);

        var files = Directory.GetFiles(_directory, "*.eml");
        Assert.Equal(2, files.Length);
        Assert.All(files, f => Assert.DoesNotContain("alice", Path.GetFileName(f), StringComparison.Ordinal));
        var text = await File.ReadAllTextAsync(files[0]);
        Assert.Contains("To: alice@example.com", text, StringComparison.Ordinal);
        Assert.Contains("From: Heimdall <no-reply@acme.localhost>", text, StringComparison.Ordinal);
        Assert.Contains("Subject: Your sign-up code", text, StringComparison.Ordinal);
    }

    [Fact]
    public void The_defaults_are_valid_and_a_bad_sender_address_is_not()
    {
        Assert.Empty(new EmailOptions().Validate());
        Assert.NotEmpty(new EmailOptions { FromAddress = "not an address" }.Validate());
        Assert.NotEmpty(new EmailOptions { BatchSize = 0 }.Validate());
    }
}
