using System.Data.Common;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace Heimdall.IntegrationTests;

/// <summary>
/// Runs an action once, just before the server sends a chosen statement or a COMMIT. So a test can break the network at
/// an exact point inside a transaction, and it does not depend on timing.
/// </summary>
public sealed class DatabaseFault : DbCommandInterceptor, IDbTransactionInterceptor
{
    /// <summary>In place of a statement: the COMMIT of a transaction.</summary>
    public const string Commit = "COMMIT";

    private string? _statement;
    private Func<Task>? _action;

    /// <summary>True when the server reached the statement and the action ran.</summary>
    public bool Fired { get; private set; }

    /// <param name="statement">A part of the SQL text, or <see cref="Commit"/>.</param>
    public void Before(string statement, Func<Task> action)
    {
        Fired = false;
        _statement = statement;
        _action = action;
    }

    public override async ValueTask<InterceptionResult<DbDataReader>> ReaderExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<DbDataReader> result,
        CancellationToken cancellationToken = default)
    {
        await FireAsync(command.CommandText);
        return result;
    }

    public override async ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default)
    {
        await FireAsync(command.CommandText);
        return result;
    }

    public async ValueTask<InterceptionResult> TransactionCommittingAsync(
        DbTransaction transaction,
        TransactionEventData eventData,
        InterceptionResult result,
        CancellationToken cancellationToken = default)
    {
        await FireAsync(Commit);
        return result;
    }

    private async Task FireAsync(string text)
    {
        if (_statement is { } statement && text.Contains(statement, StringComparison.Ordinal))
        {
            _statement = null;
            await _action!();
            Fired = true;
        }
    }
}
