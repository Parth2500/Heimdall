using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Heimdall.Application.Users;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Heimdall.Infrastructure.Passwords;

/// <summary>Settings of the breached-password check (D67).</summary>
public sealed class BreachCheckOptions
{
    public const string SectionName = "Heimdall:BreachCheck";

    /// <summary>False turns the check off. Development sets it to false, so a laptop needs no network.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>The Have I Been Pwned range API. It must end with a slash.</summary>
    public Uri Address { get; set; } = new("https://api.pwnedpasswords.com/range/");

    /// <summary>The time limit of one call. A sign-up waits for it, so it is short.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(3);

    public List<string> Validate()
    {
        var problems = new List<string>();
        if (!Address.IsAbsoluteUri || Address.Scheme != Uri.UriSchemeHttps || !Address.AbsoluteUri.EndsWith('/'))
        {
            problems.Add("Address must be an https URL that ends with a slash.");
        }

        if (Timeout <= TimeSpan.Zero || Timeout > TimeSpan.FromSeconds(30))
        {
            problems.Add("Timeout must be between 0 and 30 seconds.");
        }

        return problems;
    }
}

/// <summary>
/// k-anonymity (D67): the call carries the first 5 hex characters of the SHA-1 of the password, and the answer lists every
/// suffix with that prefix. The match runs here, so the service never learns the password or its full hash. The call asks
/// for padding, so the size of the answer does not show how many hashes match. A padded entry has a count of 0.
/// </summary>
public sealed partial class HibpBreachedPasswordCheck : IBreachedPasswordCheck
{
    private readonly HttpClient _client;
    private readonly BreachCheckOptions _options;
    private readonly ILogger<HibpBreachedPasswordCheck> _logger;

    public HibpBreachedPasswordCheck(HttpClient client, IOptions<BreachCheckOptions> options, ILogger<HibpBreachedPasswordCheck> logger)
    {
        _client = client;
        _options = options.Value;
        _logger = logger;
    }

    public async Task<BreachCheckResult> CheckAsync(string password, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(password);

        // SHA-1 is the format of the list, not a security choice here. It never protects the password.
#pragma warning disable CA5350
        var hash = Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(password)));
#pragma warning restore CA5350
        var prefix = hash[..5];
        var suffix = hash[5..];

        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(_options.Timeout);
            using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(_options.Address, prefix));
            request.Headers.Add("Add-Padding", "true");
            using var response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                LogFailed(_logger, (int)response.StatusCode);
                return BreachCheckResult.Unavailable;
            }

            var body = await response.Content.ReadAsStringAsync(timeout.Token).ConfigureAwait(false);
            return Contains(body, suffix) ? BreachCheckResult.Breached : BreachCheckResult.Clean;
        }
        catch (Exception exception) when (exception is HttpRequestException or OperationCanceledException && !cancellationToken.IsCancellationRequested)
        {
            LogFailed(_logger, 0);
            return BreachCheckResult.Unavailable;
        }
    }

    /// <summary>True when a line "SUFFIX:count" has the suffix and a count above 0.</summary>
    internal static bool Contains(string body, string suffix)
    {
        foreach (var line in body.AsSpan().EnumerateLines())
        {
            var colon = line.IndexOf(':');
            if (colon == suffix.Length
                && line[..colon].Equals(suffix, StringComparison.OrdinalIgnoreCase)
                && long.TryParse(line[(colon + 1)..].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var count)
                && count > 0)
            {
                return true;
            }
        }

        return false;
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "The breached-password check failed (status {Status}). Sign-up and reset wait until it works.")]
    private static partial void LogFailed(ILogger logger, int status);
}
