using System.Security.Cryptography;
using Heimdall.Application.Email;
using Microsoft.AspNetCore.DataProtection;

namespace Heimdall.Api.Hosting;

/// <summary>
/// Encrypts the values of an outbox row with Data Protection (D60). The servers share one key ring (D91), so any server can
/// send a row that another server wrote.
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
