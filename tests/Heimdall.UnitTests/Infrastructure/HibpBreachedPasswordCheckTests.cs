using System.Net;
using Heimdall.Application.Users;
using Heimdall.Infrastructure.Passwords;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace Heimdall.UnitTests.Infrastructure;

public class HibpBreachedPasswordCheckTests
{
    // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
    private const string Prefix = "5BAA6";
    private const string Suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

    private sealed class Handler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> respond) : HttpMessageHandler
    {
        public List<HttpRequestMessage> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request);
            return respond(request, cancellationToken);
        }
    }

    private static HibpBreachedPasswordCheck Create(Handler handler, TimeSpan? timeout = null) => new(
        new HttpClient(handler),
        Options.Create(new BreachCheckOptions { Timeout = timeout ?? TimeSpan.FromSeconds(3) }),
        NullLogger<HibpBreachedPasswordCheck>.Instance);

    private static Handler Answer(string body, HttpStatusCode status = HttpStatusCode.OK) =>
        new((_, _) => Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent(body) }));

    [Fact]
    public async Task The_call_sends_only_five_hash_characters_and_asks_for_padding()
    {
        var handler = Answer("0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n");

        await Create(handler).CheckAsync("password", CancellationToken.None);

        var request = Assert.Single(handler.Requests);
        Assert.Equal($"https://api.pwnedpasswords.com/range/{Prefix}", request.RequestUri!.AbsoluteUri);
        Assert.Equal("true", Assert.Single(request.Headers.GetValues("Add-Padding")));
    }

    [Fact]
    public async Task A_listed_suffix_with_a_count_is_breached()
    {
        var result = await Create(Answer($"0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n{Suffix}:9545824\r\n")).CheckAsync("password", CancellationToken.None);

        Assert.Equal(BreachCheckResult.Breached, result);
    }

    [Fact]
    public async Task A_padded_entry_with_a_count_of_zero_is_not_a_match()
    {
        var result = await Create(Answer($"{Suffix}:0\r\n")).CheckAsync("password", CancellationToken.None);

        Assert.Equal(BreachCheckResult.Clean, result);
    }

    [Fact]
    public async Task A_suffix_that_is_not_listed_is_clean()
    {
        var result = await Create(Answer("0018A45C4D1DEF81644B54AB7F969B88D65:1\n")).CheckAsync("password", CancellationToken.None);

        Assert.Equal(BreachCheckResult.Clean, result);
    }

    [Fact]
    public async Task A_longer_line_that_only_starts_like_the_suffix_is_not_a_match()
    {
        var result = await Create(Answer($"{Suffix}A:5\n")).CheckAsync("password", CancellationToken.None);

        Assert.Equal(BreachCheckResult.Clean, result);
    }

    [Theory]
    [InlineData(HttpStatusCode.InternalServerError)]
    [InlineData(HttpStatusCode.TooManyRequests)]
    public async Task A_failed_status_is_unavailable_never_clean(HttpStatusCode status)
    {
        var result = await Create(Answer($"{Suffix}:5", status)).CheckAsync("password", CancellationToken.None);

        Assert.Equal(BreachCheckResult.Unavailable, result);
    }

    [Fact]
    public async Task A_network_error_is_unavailable()
    {
        var handler = new Handler((_, _) => throw new HttpRequestException("down"));

        Assert.Equal(BreachCheckResult.Unavailable, await Create(handler).CheckAsync("password", CancellationToken.None));
    }

    [Fact]
    public async Task A_slow_answer_is_unavailable_after_the_time_limit()
    {
        var handler = new Handler(async (_, token) =>
        {
            await Task.Delay(TimeSpan.FromSeconds(30), token);
            return new HttpResponseMessage(HttpStatusCode.OK);
        });

        Assert.Equal(BreachCheckResult.Unavailable, await Create(handler, TimeSpan.FromMilliseconds(50)).CheckAsync("password", CancellationToken.None));
    }

    [Fact]
    public async Task A_cancelled_request_is_not_hidden_as_unavailable()
    {
        using var cancel = new CancellationTokenSource();
        await cancel.CancelAsync();
        var handler = new Handler(async (_, token) =>
        {
            await Task.Delay(TimeSpan.FromSeconds(30), token);
            return new HttpResponseMessage(HttpStatusCode.OK);
        });

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Create(handler).CheckAsync("password", cancel.Token));
    }

    [Fact]
    public void The_check_is_on_unless_the_operator_turns_it_off()
    {
        // Program reads this value to choose the check, so a deployment that sets nothing has the check (D67).
        Assert.True(new BreachCheckOptions().Enabled);
    }

    [Fact]
    public void The_options_need_an_https_address_with_a_slash()
    {
        Assert.Empty(new BreachCheckOptions().Validate());
        Assert.NotEmpty(new BreachCheckOptions { Address = new Uri("http://api.example.com/range/") }.Validate());
        Assert.NotEmpty(new BreachCheckOptions { Address = new Uri("https://api.example.com/range") }.Validate());
        Assert.NotEmpty(new BreachCheckOptions { Timeout = TimeSpan.Zero }.Validate());
    }
}
