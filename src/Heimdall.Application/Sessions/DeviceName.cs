namespace Heimdall.Application.Sessions;

/// <summary>
/// A short name for the browser of a sign-in, such as "Firefox on Windows" (D98). Every word comes from the lists below
/// and never from the header, so a crafted User-Agent cannot put its own text on the page.
/// </summary>
public static class DeviceName
{
    // Order matters: Edge, Opera, and Samsung Internet also say "Chrome", and Chrome also says "Safari".
    private static readonly (string Token, string Name)[] Browsers =
    [
        ("Edg/", "Edge"),
        ("EdgA/", "Edge"),
        ("EdgiOS/", "Edge"),
        ("OPR/", "Opera"),
        ("SamsungBrowser/", "Samsung Internet"),
        ("Firefox/", "Firefox"),
        ("FxiOS/", "Firefox"),
        ("CriOS/", "Chrome"),
        ("Chrome/", "Chrome"),
        ("Safari/", "Safari"),
    ];

    // Android also says "Linux", and an iPhone also says "Mac OS X". An iPad can send the header of a Mac.
    private static readonly (string Token, string Name)[] Systems =
    [
        ("iPhone", "iPhone"),
        ("iPad", "iPad"),
        ("Android", "Android"),
        ("Windows", "Windows"),
        ("CrOS", "ChromeOS"),
        ("Macintosh", "macOS"),
        ("Linux", "Linux"),
    ];

    /// <summary>The name, or null when the header names no known browser.</summary>
    public static string? From(string? userAgent)
    {
        if (userAgent is null || Find(Browsers, userAgent) is not { } browser)
        {
            return null;
        }

        return Find(Systems, userAgent) is { } system ? $"{browser} on {system}" : browser;
    }

    private static string? Find((string Token, string Name)[] names, string userAgent) =>
        names.FirstOrDefault(n => userAgent.Contains(n.Token, StringComparison.Ordinal)).Name;
}
