using System.Reflection;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace Heimdall.UnitTests.Architecture;

/// <summary>
/// The layer rules (CLAUDE.md, Project layout). The project files are checked because the compiler drops a reference
/// that no code uses. The compiled assemblies are checked because a package can arrive through another one.
/// </summary>
public partial class LayerRulesTests
{
    private static readonly string Root = FindRoot();

    /// <summary>Each inner layer and the client package (#43), and everything that its project file may name. Add a package here on purpose only.</summary>
    [Theory]
    [InlineData("Heimdall.Domain", new string[0])]
    [InlineData("Heimdall.Application", new[] { "Heimdall.Domain", "Microsoft.Extensions.DependencyInjection.Abstractions" })]
    [InlineData("Heimdall.AspNetCore", new[] { "Microsoft.AspNetCore.App", "Microsoft.AspNetCore.Authentication.JwtBearer", "Microsoft.AspNetCore.Authentication.OpenIdConnect", "Microsoft.Bcl.Cryptography" })]
    public void Inner_layer_project_names_only_what_it_may(string project, string[] allowed)
    {
        var file = XDocument.Load(Path.Combine(Root, "src", project, project + ".csproj"));
        var named = file.Descendants()
            .Where(e => e.Name.LocalName is "PackageReference" or "ProjectReference" or "FrameworkReference" or "Reference")
            .Select(e => e.Attribute("Include")!.Value.Replace('\\', '/'))
            .Select(value => value.EndsWith(".csproj", StringComparison.Ordinal) ? Path.GetFileNameWithoutExtension(value) : value);

        Assert.Equal("Microsoft.NET.Sdk", file.Root!.Attribute("Sdk")!.Value);
        Assert.Empty(named.Except(allowed));
    }

    [Fact]
    public void Domain_uses_only_the_runtime()
    {
        var used = References(typeof(Heimdall.Domain.Clients.Client).Assembly);

        Assert.DoesNotContain(used, name => !name.StartsWith("System.", StringComparison.Ordinal));
        Assert.DoesNotContain(used, IsOuterTechnology);
    }

    [Fact]
    public void Application_uses_no_outer_layer_and_no_web_or_database_library()
    {
        var used = References(typeof(Heimdall.Application.Common.OAuthError).Assembly);

        Assert.DoesNotContain(used, name => name is "Heimdall.Infrastructure" or "Heimdall.Api");
        Assert.DoesNotContain(used, IsOuterTechnology);
    }

    [Fact]
    public void Infrastructure_does_not_use_the_api()
    {
        Assert.DoesNotContain("Heimdall.Api", References(typeof(Heimdall.Infrastructure.DependencyInjection).Assembly));
    }

    [Fact]
    public void Source_reads_the_time_from_TimeProvider_only()
    {
        var files = Directory.EnumerateFiles(Path.Combine(Root, "src"), "*.cs", SearchOption.AllDirectories)
            .Where(path => !path.Split(Path.DirectorySeparatorChar).Any(part => part is "bin" or "obj"))
            .ToList();

        Assert.NotEmpty(files);
        Assert.Empty(files.Where(path => SystemClock().IsMatch(File.ReadAllText(path))).Select(path => Path.GetRelativePath(Root, path)));
    }

    [GeneratedRegex(@"\bDateTime(Offset)?\s*\.\s*(Now|UtcNow|Today)\b|using\s+static\s+System\.DateTime")]
    private static partial Regex SystemClock();

    private static List<string> References(Assembly assembly) => assembly.GetReferencedAssemblies().Select(a => a.Name!).ToList();

    private static bool IsOuterTechnology(string name) =>
        name.StartsWith("Microsoft.AspNetCore", StringComparison.Ordinal)
        || name.StartsWith("Microsoft.EntityFrameworkCore", StringComparison.Ordinal)
        || name.StartsWith("Npgsql", StringComparison.Ordinal);

    private static string FindRoot()
    {
        var folder = new DirectoryInfo(AppContext.BaseDirectory);
        while (folder is not null && !File.Exists(Path.Combine(folder.FullName, "Heimdall.slnx")))
        {
            folder = folder.Parent;
        }

        return folder?.FullName ?? throw new InvalidOperationException("Heimdall.slnx is above no test folder.");
    }
}
