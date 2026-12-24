using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Heimdall.Application.Keys;

namespace Heimdall.Infrastructure.Keys;

/// <summary>
/// The production key store for a deployment with no Key Vault or KMS (D97). It encrypts each private key with
/// AES-256-GCM under a master key. The encrypted key is the reference itself, so it is stored in
/// <c>signing_keys.private_key_ref</c>. The master key is in a file and never in the database.
/// </summary>
/// <remarks>
/// A copy of the database, or a backup, does not reveal a signing key. A person who controls the server can read the
/// master key and copy every signing key. Only a non-exportable key in Key Vault or KMS prevents that.
/// </remarks>
public sealed class EncryptedKeyStore : IKeyMaterialStore
{
    /// <summary>The scheme of every reference this store creates: <c>aesgcm:{master key ID}:{nonce, ciphertext, tag}</c>.</summary>
    public const string ReferencePrefix = "aesgcm:";

    public const int MasterKeySize = 32;

    private const int KeySizeInBits = 2048;
    private const int NonceSize = 12;
    private const int TagSize = 16;

    private readonly string _currentId;
    private readonly Dictionary<string, byte[]> _masterKeys = new(StringComparer.Ordinal);

    /// <param name="masterKey">Encrypts new keys, and decrypts the keys it encrypted.</param>
    /// <param name="previousMasterKeys">Only decrypt.</param>
    public EncryptedKeyStore(byte[] masterKey, params IReadOnlyList<byte[]> previousMasterKeys)
    {
        ArgumentNullException.ThrowIfNull(masterKey);
        ArgumentNullException.ThrowIfNull(previousMasterKeys);
        _currentId = Add(masterKey);
        foreach (var previous in previousMasterKeys)
        {
            Add(previous);
        }
    }

    /// <summary>Reads the master key files. A file that is missing or not valid stops the server at startup.</summary>
    public static EncryptedKeyStore FromFiles(KeyStoreOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.MasterKeyPath);
        return new EncryptedKeyStore(ReadMasterKey(options.MasterKeyPath), [.. options.PreviousMasterKeyPaths.Select(ReadMasterKey)]);
    }

    public Task<CreatedKeyMaterial> CreateRsaKeyAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var rsa = RSA.Create(KeySizeInBits);
        var publicParameters = rsa.ExportParameters(includePrivateParameters: false);
        var pkcs8 = rsa.ExportPkcs8PrivateKey();
        try
        {
            return Task.FromResult(new CreatedKeyMaterial(
                Encrypt(pkcs8),
                Base64Url.EncodeToString(publicParameters.Modulus),
                Base64Url.EncodeToString(publicParameters.Exponent)));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
        }
    }

    public Task<byte[]> SignRs256Async(string privateKeyRef, ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(privateKeyRef);
        cancellationToken.ThrowIfCancellationRequested();

        // Decrypted for each call and cleared after it, so the plain key is in memory only while it signs.
        var pkcs8 = Decrypt(privateKeyRef);
        try
        {
            using var rsa = RSA.Create();
            rsa.ImportPkcs8PrivateKey(pkcs8, out _);
            return Task.FromResult(rsa.SignData(data.Span, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs8);
        }
    }

    private static byte[] ReadMasterKey(string path)
    {
        try
        {
            return Convert.FromBase64String(File.ReadAllText(path).Trim());
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or FormatException)
        {
            // The message names the file and never its content.
            throw new InvalidOperationException(
                $"The master key file '{path}' in {KeyStoreOptions.SectionName} cannot be read. It must hold {MasterKeySize} bytes in base64. Check the path and the file rights.",
                exception);
        }
    }

    private string Add(byte[] masterKey)
    {
        if (masterKey.Length != MasterKeySize)
        {
            throw new InvalidOperationException($"A master key in {KeyStoreOptions.SectionName} must have exactly {MasterKeySize} bytes.");
        }

        // The ID tells which master key encrypted a reference. A hash of 256 random bits does not help to find them.
        var id = Convert.ToHexStringLower(SHA256.HashData(masterKey).AsSpan(0, 8));
        _masterKeys[id] = masterKey;
        return id;
    }

    private string Encrypt(byte[] plaintext)
    {
        var header = ReferencePrefix + _currentId + ":";
        var sealedKey = new byte[NonceSize + plaintext.Length + TagSize];
        var nonce = sealedKey.AsSpan(0, NonceSize);

        // A random nonce is safe here: one master key encrypts a few keys for each tenant each year, far below 2^32.
        RandomNumberGenerator.Fill(nonce);
        using var aes = new AesGcm(_masterKeys[_currentId], TagSize);
        aes.Encrypt(nonce, plaintext, sealedKey.AsSpan(NonceSize, plaintext.Length), sealedKey.AsSpan(NonceSize + plaintext.Length), Encoding.ASCII.GetBytes(header));
        return header + Base64Url.EncodeToString(sealedKey);
    }

    private byte[] Decrypt(string reference)
    {
        var parts = reference.Split(':');
        if (parts.Length != 3 || !reference.StartsWith(ReferencePrefix, StringComparison.Ordinal))
        {
            // The message never holds the reference.
            throw new InvalidOperationException("The private key reference does not belong to the encrypted key store.");
        }

        if (!_masterKeys.TryGetValue(parts[1], out var masterKey))
        {
            throw new InvalidOperationException(
                $"No master key in {KeyStoreOptions.SectionName} has the ID '{parts[1]}', which encrypted this signing key. Add the older master key to PreviousMasterKeyPaths.");
        }

        byte[] sealedKey;
        try
        {
            sealedKey = Base64Url.DecodeFromChars(parts[2]);
        }
        catch (FormatException exception)
        {
            throw new CryptographicException("The encrypted signing key is damaged.", exception);
        }

        if (sealedKey.Length <= NonceSize + TagSize)
        {
            throw new CryptographicException("The encrypted signing key is damaged.");
        }

        var plaintext = new byte[sealedKey.Length - NonceSize - TagSize];
        using var aes = new AesGcm(masterKey, TagSize);
        aes.Decrypt(
            sealedKey.AsSpan(0, NonceSize),
            sealedKey.AsSpan(NonceSize, plaintext.Length),
            sealedKey.AsSpan(NonceSize + plaintext.Length),
            plaintext,
            Encoding.ASCII.GetBytes(ReferencePrefix + parts[1] + ":"));
        return plaintext;
    }
}
