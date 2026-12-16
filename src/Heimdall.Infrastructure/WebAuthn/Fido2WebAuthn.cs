using System.Text;
using System.Text.Json;
using Fido2NetLib;
using Fido2NetLib.Objects;
using Heimdall.Application.Passkeys;
using Heimdall.Domain.Users;
using Microsoft.Extensions.Logging;

namespace Heimdall.Infrastructure.WebAuthn;

/// <summary>
/// WebAuthn with the <c>Fido2</c> library (D80). No metadata service, so the library makes no outbound call.
/// </summary>
internal sealed partial class Fido2WebAuthn : IWebAuthn
{
    private readonly ILogger<Fido2WebAuthn> _logger;

    public Fido2WebAuthn(ILogger<Fido2WebAuthn> logger)
    {
        _logger = logger;
    }

    public string CreationOptions(RelyingParty relyingParty, User user, byte[] challenge, IReadOnlyList<byte[]> existingCredentialIds) =>
        Options(relyingParty, user, challenge, existingCredentialIds).ToJson();

    public async Task<RegisteredCredential?> VerifyRegistrationAsync(
        RelyingParty relyingParty,
        User user,
        byte[] challenge,
        IReadOnlyList<byte[]> existingCredentialIds,
        string credentialJson,
        CancellationToken cancellationToken)
    {
        try
        {
            var response = JsonSerializer.Deserialize<AuthenticatorAttestationRawResponse>(credentialJson);
            if (response?.Response is null)
            {
                return null;
            }

            var result = await Library(relyingParty).MakeNewCredentialAsync(
                new MakeNewCredentialParams
                {
                    AttestationResponse = response,
                    OriginalOptions = Options(relyingParty, user, challenge, existingCredentialIds),

                    // The unique index on the credential ID refuses a second registration.
                    IsCredentialIdUniqueToUserCallback = (_, _) => Task.FromResult(true),
                },
                cancellationToken).ConfigureAwait(false);

            return new RegisteredCredential(
                result.Id, result.PublicKey, result.SignCount, result.AaGuid, result.IsBackupEligible, result.IsBackedUp);
        }
#pragma warning disable CA1031 // The answer is from the caller. The library throws several types for a bad one.
        catch (Exception exception) when (exception is not OperationCanceledException)
#pragma warning restore CA1031
        {
            // A library fault would look like a bad answer. The log keeps the reason.
            LogRefused(exception);
            return null;
        }
    }

    [LoggerMessage(Level = LogLevel.Debug, Message = "A WebAuthn registration did not verify.")]
    private partial void LogRefused(Exception exception);

    private static Fido2 Library(RelyingParty relyingParty) => new(new Fido2Configuration
    {
        RPID = relyingParty.Id,
        RPName = relyingParty.Name,
        Origins = new HashSet<string> { relyingParty.Origin },
    });

    private static CredentialCreateOptions Options(
        RelyingParty relyingParty, User user, byte[] challenge, IReadOnlyList<byte[]> existingCredentialIds)
    {
        var options = Library(relyingParty).RequestNewCredential(new RequestNewCredentialParams
        {
            User = new Fido2User { Id = user.Id.ToByteArray(), Name = user.Email, DisplayName = user.Name ?? user.Email },
            ExcludeCredentials = [.. existingCredentialIds.Select(id => new PublicKeyCredentialDescriptor(id))],

            // D82 and D83: a discoverable credential, with the user checked, and no attestation.
            AuthenticatorSelection = new AuthenticatorSelection
            {
                ResidentKey = ResidentKeyRequirement.Required,
                UserVerification = UserVerificationRequirement.Required,
            },
            AttestationPreference = AttestationConveyancePreference.None,

            // ES256 and RS256 only.
            PubKeyCredParams = [PubKeyCredParam.ES256, PubKeyCredParam.RS256],
        });

        // The stored challenge replaces the random one of the library, so the answer must use it (D84).
        options.Challenge = challenge;
        return options;
    }
}
