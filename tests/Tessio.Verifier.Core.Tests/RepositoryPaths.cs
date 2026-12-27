namespace Tessio.Verifier.Core.Tests;

/// <summary>The repository's root, for the tests that read the library's source rather than run it.</summary>
internal static class RepositoryPaths
{
    public static string Root()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "Tessio.Verifier.sln"))) return dir.FullName;
        }

        throw new InvalidOperationException("Tessio.Verifier.sln not found above the test assembly.");
    }
}
