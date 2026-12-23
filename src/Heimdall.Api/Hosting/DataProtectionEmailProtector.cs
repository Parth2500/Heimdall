using System.Security.Cryptography;
using Heimdall.Application.Email;
using Microsoft.AspNetCore.DataProtection;

namespace Heimdall.Api.Hosting;

/// <summary>
/// Encrypts the values of an outbox row with Data Protection (D60). Each server has its own key ring today, so a server
/// cannot open a row of another server. #68 must be done before Heimdall runs on two servers.
/// </summary>
internal sealed class DataProtectionEmailProtector : IEmailProtector
{
    private readonly IDataProtector _protector;

    public DataProtectionEmailProtector(IDataProtectionProvider provider)
    {
        _protector = provider.CreateProtector("Heimdall.EmailOutbox.v1");
    }

    public string Protect(string plain) => _protector.Protect(plain);

    public string? Unprotect(string protectedValue)
    {
        try
        {
            return _protector.Unprotect(protectedValue);
        }
        catch (CryptographicException)
        {
            return null;
        }
    }
}
