namespace Heimdall.Fuzz;

/// <summary>A parser under test. It must return a result for every input. An exception is a finding.</summary>
internal interface IFuzzTarget
{
    void Run(byte[] input);
}

/// <summary>
/// The rules for every target: no exception, and no allocation without a limit. The driver checks the time
/// (<c>-timeout</c>).
/// </summary>
internal static class Rules
{
    // Far above what a parser needs for one request, and far below what a server cannot carry for many requests.
    private const long MaxAllocatedBytes = 4 * 1024 * 1024;

    private static bool _warm;

    public static void Run(IFuzzTarget target, byte[] input)
    {
        if (!_warm)
        {
            // The first run also pays for static data. The limit is for the parser only.
            target.Run(input);
            _warm = true;
        }

        var before = GC.GetAllocatedBytesForCurrentThread();
        target.Run(input);
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Require(allocated <= MaxAllocatedBytes, $"One input of {input.Length} bytes allocated {allocated} bytes.");
    }

    public static void Require(bool condition, string rule)
    {
        if (!condition)
        {
            throw new InvalidOperationException("Rule broken: " + rule);
        }
    }
}
