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

    [LoggerMessage(Level = LogLevel.Debug, Message = "A WebAuthn answer did not verify.")]
    private partial void LogRefused(Exception exception);

    public string AssertionOptions(RelyingParty relyingParty, byte[] challenge) => SignInOptions(relyingParty, challenge).ToJson();

    public byte[]? ReadCredentialId(string credentialJson) => ReadAssertion(credentialJson)?.RawId;

    public async Task<VerifiedAssertion?> VerifyAssertionAsync(
        RelyingParty relyingParty, byte[] challenge, Passkey passkey, string credentialJson, CancellationToken cancellationToken)
    {
        var response = ReadAssertion(credentialJson);
        var userHandle = passkey.UserId.ToByteArray();

        // A discoverable credential names its user. A missing or a different user handle is refused.
        if (response?.Response?.UserHandle is not { } handle || !handle.AsSpan().SequenceEqual(userHandle))
        {
            return null;
        }

        try
        {
            var result = await Library(relyingParty).MakeAssertionAsync(
                new MakeAssertionParams
                {
                    AssertionResponse = response,
                    OriginalOptions = SignInOptions(relyingParty, challenge),
                    StoredPublicKey = passkey.PublicKey,

                    // Zero turns off the counter check of the library, so that the store can refuse and audit it (D87).
                    StoredSignatureCounter = 0,
                    IsUserHandleOwnerOfCredentialIdCallback = (args, _) =>
                        Task.FromResult(args.UserHandle.AsSpan().SequenceEqual(userHandle)),
                },
                cancellationToken).ConfigureAwait(false);
            return new VerifiedAssertion(result.SignCount, result.IsBackedUp);
        }
#pragma warning disable CA1031 // The answer is from the caller. The library throws several types for a bad one.
        catch (Exception exception) when (exception is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogRefused(exception);
            return null;
        }
    }

    private static AuthenticatorAssertionRawResponse? ReadAssertion(string credentialJson)
    {
        try
        {
            var response = JsonSerializer.Deserialize<AuthenticatorAssertionRawResponse>(credentialJson);
            return response?.RawId is { Length: > 0 and <= Passkey.MaxCredentialIdLength } ? response : null;
        }
        catch (Exception exception) when (exception is JsonException or FormatException or ArgumentException)
        {
            return null;
        }
    }

    private static AssertionOptions SignInOptions(RelyingParty relyingParty, byte[] challenge)
    {
        var options = Library(relyingParty).GetAssertionOptions(new GetAssertionOptionsParams
        {
            AllowedCredentials = [],
            UserVerification = UserVerificationRequirement.Required,
        });
        options.Challenge = challenge;
        return options;
    }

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
