using Heimdall.Fuzz;
using Heimdall.Fuzz.Targets;
using SharpFuzz;

// One harness for each parser that reads bytes from an attacker (#75). See docs/development.md, Fuzzing.
//   Heimdall.Fuzz <target>             libFuzzer mode: the libfuzzer-dotnet driver starts this process.
//   Heimdall.Fuzz <target> <path>...   replay mode: runs each file once, with no fuzzer and no instrumentation.
var targets = new Dictionary<string, Func<IFuzzTarget>>(StringComparer.Ordinal)
{
    ["jwt"] = () => new JwtTarget(),
    ["dpop-proof"] = () => new DpopProofTarget(),
    ["client-assertion"] = () => new ClientAssertionTarget(),
    ["oauth-form"] = () => new OAuthFormTarget(),
    ["public-jwk"] = () => new PublicJwkTarget(),
};

if (args.Length == 0 || !targets.TryGetValue(args[0], out var create))
{
    Console.Error.WriteLine("Usage: Heimdall.Fuzz <" + string.Join('|', targets.Keys) + "> [file or folder]...");
    return 2;
}

if (args.Length == 1)
{
    // The instrumented assemblies need the shared memory of the driver, so no code of Heimdall runs before the first input.
    IFuzzTarget? fuzzed = null;
    Fuzzer.LibFuzzer.Run(data => Rules.Run(fuzzed ??= create(), data.ToArray()));
    return 0;
}

var target = create();

var files = args.Skip(1)
    .SelectMany(path => Directory.Exists(path) ? Directory.EnumerateFiles(path) : [path])
    .Order(StringComparer.Ordinal)
    .ToList();
foreach (var file in files)
{
    try
    {
        Rules.Run(target, File.ReadAllBytes(file));
    }
    catch (Exception)
    {
        Console.Error.WriteLine("Failed: " + file);
        throw;
    }
}

Console.WriteLine($"{args[0]}: {files.Count} inputs passed.");
return files.Count > 0 ? 0 : 1;
