using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Heimdall.IntegrationTests.Api;

/// <summary>A self-signed certificate in a temporary PKCS#12 file, for the Data Protection key ring (D91).</summary>
internal sealed class TestCertificate : IDisposable
{
    public const string Password = "test-only-password";

    public TestCertificate(bool useEcdsa = false)
    {
        using var rsa = RSA.Create(2048);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = useEcdsa
            ? new CertificateRequest("CN=heimdall-key-ring-test", ecdsa, HashAlgorithmName.SHA256)
            : new CertificateRequest("CN=heimdall-key-ring-test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        File.WriteAllBytes(Path, certificate.Export(X509ContentType.Pkcs12, Password));
    }

    public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"heimdall-key-ring-{Guid.NewGuid():N}.pfx");

    public void Dispose() => File.Delete(Path);
}
