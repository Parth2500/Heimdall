namespace Heimdall.Infrastructure.Keys;

/// <summary>The master keys of <see cref="EncryptedKeyStore"/> (D97).</summary>
public sealed class KeyStoreOptions
{
    public const string SectionName = "Heimdall:KeyStore";

    /// <summary>
    /// A file with the master key: 32 random bytes in base64. It encrypts each new signing key. Every server needs the
    /// same file. Required outside Development.
    /// </summary>
    public string? MasterKeyPath { get; set; }

    /// <summary>Older master keys. They only decrypt signing keys that they encrypted before a change.</summary>
    public IList<string> PreviousMasterKeyPaths { get; } = [];
}
