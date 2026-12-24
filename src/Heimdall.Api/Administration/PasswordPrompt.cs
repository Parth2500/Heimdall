using System.Text;

namespace Heimdall.Api.Administration;

/// <summary>Reads a new password from standard input (D104). At a terminal it hides the input and asks twice.</summary>
internal static class PasswordPrompt
{
    /// <returns>The password, or null when there is none or the two entries differ.</returns>
    public static string? Read()
    {
        if (Console.IsInputRedirected)
        {
            return Console.In.ReadLine();
        }

        // The first use of the keyboard turns the echo off. It must come before the prompt, or fast typing shows.
        _ = Console.KeyAvailable;
        var first = ReadHidden("Password: ");
        return ReadHidden("Password again: ") == first ? first : null;
    }

    // The prompt goes to standard error: standard output holds only the result of the command.
    private static string ReadHidden(string prompt)
    {
        Console.Error.Write(prompt);
        var text = new StringBuilder();
        while (Console.ReadKey(intercept: true) is { Key: not ConsoleKey.Enter } key)
        {
            if (key.Key == ConsoleKey.Backspace)
            {
                text.Length = Math.Max(0, text.Length - 1);
            }
            else if (!char.IsControl(key.KeyChar))
            {
                text.Append(key.KeyChar);
            }
        }

        Console.Error.WriteLine();
        return text.ToString();
    }
}
