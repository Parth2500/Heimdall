using System.Text;
using Heimdall.Api.Endpoints;
using Heimdall.Application.Clients;
using Heimdall.Application.Common;
using Heimdall.Domain.Common;
using Heimdall.Domain.Tokens;
using Heimdall.Infrastructure.Clients;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Heimdall.Fuzz.Targets;

/// <summary>
/// <c>OAuthFormReader</c>, which holds the form and client rules of <c>/token</c>, <c>/revoke</c>, <c>/par</c>, and
/// <c>/introspect</c>, then the parsers of the parameter values.
/// </summary>
/// <remarks>
/// The input is the content type, a line feed, the Authorization header, a line feed, and the body. An empty
/// Authorization line sends no header. A line that starts with <c>~</c> is the text inside a Basic header: the harness
/// encodes it, because a fuzzer rarely changes base64 into other valid base64.
/// </remarks>
internal sealed class OAuthFormTarget : IFuzzTarget
{
    private readonly ServiceProvider _services = new ServiceCollection()
        .AddSingleton<IClientAssertionValidator>(new ClientAssertionValidator(new FixedClock()))
        .BuildServiceProvider();

    public void Run(byte[] input)
    {
        var first = Array.IndexOf(input, (byte)'\n');
        var second = first < 0 ? -1 : Array.IndexOf(input, (byte)'\n', first + 1);
        if (second < 0)
        {
            return;
        }

        var body = input[(second + 1)..];
        var context = new DefaultHttpContext { RequestServices = _services };
        context.Request.Method = "POST";
        context.Request.ContentType = Encoding.UTF8.GetString(input, 0, first);
        context.Request.Body = new MemoryStream(body);
        context.Request.ContentLength = body.Length;
        var authorization = input.AsSpan((first + 1)..second);
        if (authorization.Length > 0)
        {
            context.Request.Headers.Authorization = authorization[0] == '~'
                ? "Basic " + Convert.ToBase64String(authorization[1..])
                : Encoding.UTF8.GetString(authorization);
        }

        var parsed = OAuthFormReader.ReadAsync(context).GetAwaiter().GetResult();
        if (parsed.Error is not null)
        {
            Rules.Require(parsed is { Form: null, ClientId: null, ClientSecret: null, ClientAssertion: null }, "a refused request gives no value");
            return;
        }

        var form = parsed.Form!;
        Rules.Require(parsed.ClientId != string.Empty, "a client ID is null or has text");
        Rules.Require(parsed.ClientSecret is null || parsed.ClientId is not null, "a secret comes with a client ID");
        Rules.Require(form.All(p => p.Value.Count == 1), "each parameter comes once");
        Rules.Require(!form.ContainsKey("client_secret"), "a secret never comes in the body");

        // PostgreSQL refuses U+0000 in text, and the grants write the client ID to the audit log.
        Rules.Require(parsed.ClientId?.Contains('\0', StringComparison.Ordinal) != true, "a client ID can be stored");
        Rules.Require(form.All(p => !p.Value.ToString().Contains('\0', StringComparison.Ordinal)), "a parameter can be stored");

        // What /par does with the form, and the parsers that the grants run on the values.
        _ = form.ToDictionary(p => p.Key, p => p.Value.ToString(), StringComparer.Ordinal);
        foreach (var value in form.Select(p => p.Value.ToString()))
        {
            _ = ScopeParser.Parse(value);
            _ = Pkce.IsValidVerifier(value);
            _ = Pkce.IsValidChallenge(value);
            _ = KeyThumbprint.IsValid(value);
            _ = AuthorizationRequest.IsLoginHint(value);
            _ = value.Length > 0 ? TokenHash.Compute(value) : default;
        }
    }
}
