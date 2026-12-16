using Heimdall.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Heimdall.UnitTests.Architecture;

public class MigrationTests
{
    /// <summary>A model change with no migration would start a server against a schema that it does not match (#74).</summary>
    [Fact]
    public void Model_has_no_change_without_a_migration()
    {
        using var db = new DesignTimeDbContextFactory().CreateDbContext([]);

        Assert.False(db.Database.HasPendingModelChanges(), "Add a migration: dotnet ef migrations add <Name>.");
    }
}
