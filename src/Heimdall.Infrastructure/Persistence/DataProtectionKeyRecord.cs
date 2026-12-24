namespace Heimdall.Infrastructure.Persistence;

/// <summary>
/// A row in <c>data_protection_keys</c>: one element of the Data Protection key ring that all servers share (D91). It is
/// a platform table with no tenant. Only <c>heimdall_platform</c> can read it.
/// </summary>
public sealed class DataProtectionKeyRecord
{
    /// <summary>The name that Data Protection gives the element, for example <c>key-{guid}</c>. It is unique.</summary>
    public string FriendlyName { get; set; } = string.Empty;

    /// <summary>The element. Outside Development, its secret part is encrypted with the key ring certificate.</summary>
    public string Xml { get; set; } = string.Empty;
}
