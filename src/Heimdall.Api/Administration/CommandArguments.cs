namespace Heimdall.Api.Administration;

/// <summary>
/// The arguments after a command name: values by position, options with a value (<c>--name value</c>), and flags. An
/// unknown option is an error, so a typing mistake cannot leave out a security setting without a message.
/// </summary>
internal sealed class CommandArguments
{
    private readonly Dictionary<string, List<string>> _options = new(StringComparer.Ordinal);
    private readonly HashSet<string> _flags = new(StringComparer.Ordinal);
    private readonly List<string> _values = [];

    private CommandArguments()
    {
    }

    public string this[int position] => _values[position];

    public bool Has(string flag) => _flags.Contains(flag);

    public IReadOnlyList<string> All(string option) => _options.TryGetValue(option, out var values) ? values : [];

    /// <summary>The value of an option that may appear once, or null.</summary>
    /// <exception cref="UsageException">The option appears more than once.</exception>
    public string? Single(string option) => All(option) switch
    {
        [] => null,
        [var value] => value,
        _ => throw new UsageException($"The option {option} may appear only once."),
    };

    /// <summary>The value of an option that must appear once.</summary>
    /// <exception cref="UsageException">The option is missing or appears more than once.</exception>
    public string Required(string option) => Single(option) ?? throw new UsageException($"The option {option} is missing.");

    /// <param name="args">All arguments. The first one is the command name.</param>
    /// <exception cref="UsageException">The arguments do not fit.</exception>
    public static CommandArguments Parse(IReadOnlyList<string> args, int positions, string[] options, string[] flags)
    {
        var result = new CommandArguments();
        for (var i = 1; i < args.Count; i++)
        {
            var arg = args[i];
            if (!arg.StartsWith("--", StringComparison.Ordinal))
            {
                result._values.Add(arg);
            }
            else if (flags.Contains(arg, StringComparer.Ordinal))
            {
                result._flags.Add(arg);
            }
            else if (!options.Contains(arg, StringComparer.Ordinal))
            {
                throw new UsageException($"Unknown option '{arg}'.");
            }
            else if (i + 1 == args.Count || args[i + 1].StartsWith("--", StringComparison.Ordinal))
            {
                throw new UsageException($"The option {arg} needs a value.");
            }
            else
            {
                if (!result._options.TryGetValue(arg, out var values))
                {
                    result._options[arg] = values = [];
                }

                values.Add(args[++i]);
            }
        }

        return result._values.Count == positions
            ? result
            : throw new UsageException($"The command needs {positions} values before its options, but it got {result._values.Count}.");
    }
}

/// <summary>The arguments of a command do not fit. The message is for the operator.</summary>
internal sealed class UsageException(string message) : Exception(message);
