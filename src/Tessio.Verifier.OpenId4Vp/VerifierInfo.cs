using System.Text.Json;
using System.Text.Json.Nodes;

namespace Tessio.Verifier.OpenId4Vp;

/// <summary>
/// Checks a <c>verifier_info</c> value against the shape OpenID4VP 1.0 defines for it, so a malformed one is
/// refused when the request is built rather than by the wallet that receives it.
/// </summary>
// SPEC: OpenID4VP 1.0 §5.1, verifier_info: "A non-empty array of attestations about the Verifier relevant to the
// Credential Request." Each object has "format: REQUIRED. A string", "data: REQUIRED. An object or string" and
// "credential_ids: OPTIONAL. A non-empty array of strings … Each string matches the id field in a DCQL Credential
// Query."
internal static class VerifierInfo
{
    /// <summary>
    /// Parses <paramref name="verifierInfoJson"/> and returns it as the array to place in the request. Throws
    /// <see cref="ArgumentException"/> naming what is wrong. <paramref name="dcqlQuery"/> is the request's own
    /// query, which every <c>credential_ids</c> entry must name.
    /// </summary>
    public static JsonArray Parse(string verifierInfoJson, JsonNode? dcqlQuery, string paramName)
    {
        JsonNode? node;
        try
        {
            node = JsonNode.Parse(verifierInfoJson);
        }
        catch (JsonException e)
        {
            throw new ArgumentException($"verifier_info is not JSON: {e.Message}", paramName, e);
        }

        if (node is not JsonArray { Count: > 0 } entries)
        {
            throw new ArgumentException("verifier_info must be a non-empty array.", paramName);
        }

        // Read defensively: a query that is not an object holds no ids, so every credential_ids entry is refused.
        var queryIds = ((dcqlQuery as JsonObject)?["credentials"] as JsonArray ?? [])
            .Select(credential => ((credential as JsonObject)?["id"] as JsonValue)?.TryGetValue<string>(out var id) == true ? id : null)
            .OfType<string>()
            .ToHashSet(StringComparer.Ordinal);

        for (var i = 0; i < entries.Count; i++)
        {
            if (entries[i] is not JsonObject entry)
            {
                throw new ArgumentException($"verifier_info[{i}] must be an object.", paramName);
            }

            if (!IsNonEmptyString(entry["format"]))
            {
                throw new ArgumentException($"verifier_info[{i}].format must be a non-empty string.", paramName);
            }

            if (!(IsNonEmptyString(entry["data"]) || entry["data"] is JsonObject { Count: > 0 }))
            {
                throw new ArgumentException($"verifier_info[{i}].data must be a non-empty object or string.", paramName);
            }

            if (entry.ContainsKey("credential_ids"))
            {
                if (entry["credential_ids"] is not JsonArray { Count: > 0 } ids || !ids.All(IsNonEmptyString))
                {
                    throw new ArgumentException(
                        $"verifier_info[{i}].credential_ids must be a non-empty array of strings.", paramName);
                }

                var unknown = ids.Select(id => id!.GetValue<string>()).Where(id => !queryIds.Contains(id)).ToList();
                if (unknown.Count > 0)
                {
                    throw new ArgumentException(
                        $"verifier_info[{i}].credential_ids names {string.Join(", ", unknown)}, which no credential query "
                        + "in dcql_query has as its id.",
                        paramName);
                }
            }
        }

        return entries;
    }

    private static bool IsNonEmptyString(JsonNode? node) =>
        node is JsonValue value && value.TryGetValue<string>(out var text) && !string.IsNullOrWhiteSpace(text);
}
