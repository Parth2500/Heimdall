using System.Text;
using Heimdall.Api.Endpoints;
using Heimdall.Application.Common;
using Microsoft.AspNetCore.Http;

namespace Heimdall.UnitTests.Api;

/// <summary>
/// Inputs that the fuzz harness found (#75, tests/Heimdall.Fuzz). PostgreSQL refuses U+0000 in text, so each of these
/// requests ended in a 500.
/// </summary>
public class OAuthFormReaderFindingsTests
{
    private static Task<OAuthForm> Read(string body, string? basic = null)
    {
        var bytes = Encoding.UTF8.GetBytes(body);
        var context = new DefaultHttpContext();
        context.Request.Method = "POST";
        context.Request.ContentType = "application/x-www-form-urlencoded";
        context.Request.Body = new MemoryStream(bytes);
        context.Request.ContentLength = bytes.Length;
        if (basic is not null)
        {
            context.Request.Headers.Authorization = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(basic));
        }

        return OAuthFormReader.ReadAsync(context);
    }

    [Theory]
    [InlineData("client_id=spa&state=a\0b")]
    [InlineData("client_id=\0")]
    [InlineData("client_id=spa&sta\0te=a")]
    public async Task Raw_NUL_byte_in_the_form_is_refused(string body)
    {
        var form = await Read(body);

        Assert.Equal(OAuthError.InvalidRequestCode, form.Error!.Code);
        Assert.Equal("NUL character in the form", form.Error.AuditDetail);
    }

    [Theory]
    [InlineData("a%00b:secret")]
    [InlineData("a\0b:secret")]
    [InlineData("web:%00")]
    public async Task NUL_in_the_Basic_credentials_is_refused(string credentials)
    {
        var form = await Read("grant_type=client_credentials", credentials);

        Assert.Equal(OAuthError.InvalidClientCode, form.Error!.Code);
        Assert.Equal("NUL character in the Basic credentials", form.Error.AuditDetail);
    }
}
