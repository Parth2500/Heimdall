using Heimdall.Application.Email;

namespace Heimdall.UnitTests.Application;

public sealed class EmailTemplatesTests
{
    private static readonly EmailValues WithCode = new("Acme", "123456");

    [Theory]
    [InlineData(EmailTemplate.SignUpCode)]
    [InlineData(EmailTemplate.ResetCode)]
    [InlineData(EmailTemplate.EmailChangeCode)]
    public void A_code_email_has_the_code_in_the_body_and_never_in_the_subject(EmailTemplate template)
    {
        var message = EmailTemplates.Render(template, "a@example.com", WithCode);

        Assert.Contains("123456", message.Body, StringComparison.Ordinal);
        Assert.DoesNotContain("123456", message.Subject, StringComparison.Ordinal);
        Assert.Contains("Acme", message.Body, StringComparison.Ordinal);
        Assert.Equal("a@example.com", message.To);
        Assert.Contains("never asks you for this code", message.Body, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(EmailTemplate.SignUpAccountExists)]
    [InlineData(EmailTemplate.ResetNoAccount)]
    [InlineData(EmailTemplate.PasswordChanged)]
    [InlineData(EmailTemplate.PasswordChangedByUser)]
    [InlineData(EmailTemplate.EmailChangeAddressInUse)]
    [InlineData(EmailTemplate.EmailChanged)]
    public void An_email_without_a_code_holds_no_code_even_when_a_value_is_given(EmailTemplate template)
    {
        // R3: the "account exists" and "no account" emails give a reader nothing to pass on.
        var message = EmailTemplates.Render(template, "a@example.com", WithCode);

        Assert.DoesNotContain("123456", message.Body, StringComparison.Ordinal);
        Assert.DoesNotContain("123456", message.Subject, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void A_code_email_without_a_code_is_refused(string? code)
    {
        Assert.Throws<ArgumentException>(() => EmailTemplates.Render(EmailTemplate.SignUpCode, "a@example.com", new EmailValues("Acme", code)));
    }

    [Fact]
    public void An_unknown_template_is_refused()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => EmailTemplates.Render((EmailTemplate)99, "a@example.com", WithCode));
    }
}
