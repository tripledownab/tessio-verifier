namespace Tessio.Verifier.Core;

/// <summary>
/// The values a class of string constants publishes, read from the constants themselves so a value added there is
/// published without a second edit. Behind <see cref="ErrorCodes.IsPublished"/>, <see cref="ErrorReasons.IsPublished"/>
/// and the mdoc package's code check.
/// </summary>
internal static class PublishedConstants
{
    internal static HashSet<string> Of(Type type) => type
        .GetFields(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static)
        .Where(f => f.IsLiteral && f.FieldType == typeof(string))
        .Select(f => (string)f.GetRawConstantValue()!)
        .ToHashSet(StringComparer.Ordinal);
}
