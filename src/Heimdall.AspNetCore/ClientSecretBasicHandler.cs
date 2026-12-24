using System.Net.Http.Headers;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;

namespace Heimdall.AspNetCore;

/// <summary>
/// Moves the client secret from the form body to the <c>Authorization</c> header (<c>client_secret_basic</c>). The
/// OpenID Connect handler can send it in the body only, to the token endpoint and to the PAR endpoint. This runs under
/// both, and a request without a secret passes unchanged.
/// </summary>
internal sealed class ClientSecretBasicHandler(HttpMessageHandler inner) : DelegatingHandler(inner)
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (request.Content is FormUrlEncodedContent body)
        {
            var form = QueryHelpers.ParseQuery(await body.ReadAsStringAsync(cancellationToken).ConfigureAwait(false));
            if (form.Remove("client_secret", out var secret))
            {
                // RFC 6749, section 2.3.1: the ID and the secret are form-urlencoded before they are joined.
                var credentials = Uri.EscapeDataString(form["client_id"].ToString()) + ":" + Uri.EscapeDataString(secret.ToString());
                request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(credentials)));
                request.Content = new FormUrlEncodedContent(form.Select(p => KeyValuePair.Create(p.Key, p.Value.ToString())));
            }
        }

        return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
    }
}
