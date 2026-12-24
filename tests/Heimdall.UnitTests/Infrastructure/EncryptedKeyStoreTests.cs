using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Heimdall.Infrastructure.Keys;

namespace Heimdall.UnitTests.Infrastructure;

public sealed class EncryptedKeyStoreTests : IDisposable
{
    private static readonly byte[] Data = Encoding.ASCII.GetBytes("header.payload");

    private readonly byte[] _masterKey = RandomNumberGenerator.GetBytes(32);
    private readonly string _directory = Directory.CreateTempSubdirectory("heimdall-tests-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private static bool Verify(string n, string e, byte[] signature)
    {
        using var rsa = RSA.Create(new RSAParameters { Modulus = Base64Url.DecodeFromChars(n), Exponent = Base64Url.DecodeFromChars(e) });
        return rsa.VerifyData(Data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    }

    private string WriteFile(string content)
    {
        var path = Path.Combine(_directory, Guid.NewGuid().ToString("N"));
        File.WriteAllText(path, content);
        return path;
    }

    [Fact]
    public async Task Created_key_signs_on_another_server_with_the_same_master_key()
    {
        var created = await new EncryptedKeyStore(_masterKey).CreateRsaKeyAsync(CancellationToken.None);

        var signature = await new EncryptedKeyStore([.. _masterKey]).SignRs256Async(created.PrivateKeyRef, Data, CancellationToken.None);

        Assert.Equal(2048, Base64Url.DecodeFromChars(created.N).Length * 8);
        Assert.True(Verify(created.N, created.E, signature));
    }

    [Fact]
    public async Task Reference_does_not_hold_the_plain_key()
    {
        var created = await new EncryptedKeyStore(_masterKey).CreateRsaKeyAsync(CancellationToken.None);

        var parts = created.PrivateKeyRef.Split(':');
        var stored = Base64Url.DecodeFromChars(parts[2]);

        // A plain PKCS#8 key contains the modulus.
        Assert.Equal("aesgcm", parts[0]);
        Assert.Equal(-1, stored.AsSpan().IndexOf(Base64Url.DecodeFromChars(created.N)));
        Assert.True(created.PrivateKeyRef.Length <= 4096);
    }

    [Fact]
    public async Task Previous_master_key_opens_old_keys_and_encrypts_no_new_key()
    {
        var oldStore = new EncryptedKeyStore(_masterKey);
        var before = await oldStore.CreateRsaKeyAsync(CancellationToken.None);
        var store = new EncryptedKeyStore(RandomNumberGenerator.GetBytes(32), _masterKey);

        var signature = await store.SignRs256Async(before.PrivateKeyRef, Data, CancellationToken.None);
        var after = await store.CreateRsaKeyAsync(CancellationToken.None);

        Assert.True(Verify(before.N, before.E, signature));
        await Assert.ThrowsAsync<InvalidOperationException>(() => oldStore.SignRs256Async(after.PrivateKeyRef, Data, CancellationToken.None));
    }

    [Fact]
    public async Task Another_master_key_cannot_sign()
    {
        var created = await new EncryptedKeyStore(_masterKey).CreateRsaKeyAsync(CancellationToken.None);
        var other = new EncryptedKeyStore(RandomNumberGenerator.GetBytes(32));

        var failure = await Assert.ThrowsAsync<InvalidOperationException>(() => other.SignRs256Async(created.PrivateKeyRef, Data, CancellationToken.None));

        Assert.DoesNotContain(created.PrivateKeyRef, failure.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(100)]
    [InlineData(-1)]
    public async Task Changed_byte_is_refused(int position)
    {
        // The first byte is in the nonce, the last one is in the tag.
        var store = new EncryptedKeyStore(_masterKey);
        var parts = (await store.CreateRsaKeyAsync(CancellationToken.None)).PrivateKeyRef.Split(':');
        var stored = Base64Url.DecodeFromChars(parts[2]);
        stored[position < 0 ? ^1 : position] ^= 1;

        await Assert.ThrowsAnyAsync<CryptographicException>(() =>
            store.SignRs256Async($"{parts[0]}:{parts[1]}:{Base64Url.EncodeToString(stored)}", Data, CancellationToken.None));
    }

    [Theory]
    [InlineData("")]
    [InlineData("AAAA")]
    [InlineData("not base64!")]
    public async Task Damaged_value_is_refused(string value)
    {
        var store = new EncryptedKeyStore(_masterKey);
        var id = (await store.CreateRsaKeyAsync(CancellationToken.None)).PrivateKeyRef.Split(':')[1];

        await Assert.ThrowsAnyAsync<CryptographicException>(() => store.SignRs256Async($"aesgcm:{id}:{value}", Data, CancellationToken.None));
    }

    [Theory]
    [InlineData("devfile:0123")]
    [InlineData("devfile:a:b")]
    [InlineData("aesgcm:0123")]
    [InlineData("https://vault.example.net/keys/k1/v1")]
    public async Task Reference_of_another_store_is_refused(string reference)
    {
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            new EncryptedKeyStore(_masterKey).SignRs256Async(reference, Data, CancellationToken.None));
    }

    [Fact]
    public async Task Master_keys_are_read_from_files()
    {
        var before = await new EncryptedKeyStore(_masterKey).CreateRsaKeyAsync(CancellationToken.None);
        var options = new KeyStoreOptions { MasterKeyPath = WriteFile(Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)) + "\n") };
        options.PreviousMasterKeyPaths.Add(WriteFile(Convert.ToBase64String(_masterKey)));

        var signature = await EncryptedKeyStore.FromFiles(options).SignRs256Async(before.PrivateKeyRef, Data, CancellationToken.None);

        Assert.True(Verify(before.N, before.E, signature));
    }

    [Fact]
    public void Missing_file_is_refused()
    {
        var options = new KeyStoreOptions { MasterKeyPath = Path.Combine(_directory, "missing") };

        Assert.Throws<InvalidOperationException>(() => EncryptedKeyStore.FromFiles(options));
    }

    [Theory]
    [InlineData("")]
    [InlineData("secret-value!")]
    [InlineData("c2hvcnQ=")]
    public void File_without_a_32_byte_key_is_refused_and_its_content_stays_out_of_the_error(string content)
    {
        var options = new KeyStoreOptions { MasterKeyPath = WriteFile(content) };

        var failure = Assert.Throws<InvalidOperationException>(() => EncryptedKeyStore.FromFiles(options));

        if (content.Length > 0)
        {
            Assert.DoesNotContain(content, failure.ToString(), StringComparison.Ordinal);
        }
    }
}
