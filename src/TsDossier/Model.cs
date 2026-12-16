using System.Text;

namespace TsDossier;

/// <summary>
/// One rejected record or bundle element. Printed as `reject: &lt;reason&gt; @ &lt;where&gt;`;
/// bundle-derived text is control-escaped at print time only, so one reject stays
/// one line (no forged `ingest:` lines) without touching the validated content.
/// </summary>
public sealed record Reject(string Reason, string Where)
{
    public override string ToString() => $"reject: {Escape(Reason)} @ {Escape(Where)}";

    /// <summary>Replaces U+0000–U+001F and U+007F with a `\uXXXX` escape (lowercase hex).</summary>
    public static string Escape(string s)
    {
        var needs = false;
        foreach (var c in s)
        {
            if (c < ' ' || c == '\u007f')
            {
                needs = true;
                break;
            }
        }

        if (!needs)
        {
            return s;
        }

        var sb = new StringBuilder(s.Length + 16);
        foreach (var c in s)
        {
            if (c < ' ' || c == '\u007f')
            {
                sb.Append("\\u").Append(((int)c).ToString("x4"));
            }
            else
            {
                sb.Append(c);
            }
        }

        return sb.ToString();
    }
}

/// <summary>The validated manifest (finding bundle header, module-contract §3).</summary>
public sealed record ManifestData(
    string Module,
    string ModuleVersion,
    string ImageDigest,
    string RunId,
    DateTime StartedUtc,
    DateTime FinishedUtc,
    int ExitCode,
    Dictionary<string, string> ToolVersions,
    string ConfigHash,
    string LaneFingerprint,
    string RawJson,
    string BundleSha);

public sealed record EvidenceClaim(string BlobSha, string MediaType, long Bytes);

/// <summary>A re-validated finding record; <see cref="NormalizedSubject"/> is the stored form.</summary>
public sealed record FindingRecord(
    string Type,
    string Subject,
    string NormalizedSubject,
    string ObservedAt,
    string Value,
    string Locator,
    double Confidence,
    EvidenceClaim Evidence,
    string SourceTool,
    string SourceVersion,
    int Line);

/// <summary>An artifact file validated against the manifest sha256 map.</summary>
public sealed record ArtifactFile(string FileName, string Sha256, long Bytes, string Path);

/// <summary>Result of reading a bundle: fatal = exit-2 config error (short-circuits), else rejects.</summary>
public sealed class BundleReport
{
    public string? Fatal { get; set; }
    public List<Reject> Rejects { get; } = new();
    public ManifestData? Manifest { get; set; }
    public List<FindingRecord> Records { get; } = new();
    public List<ArtifactFile> Artifacts { get; } = new();
    public int DeclaredRecords { get; set; }
    public int DeclaredArtifacts { get; set; }
    public int RecomputedRecords { get; set; }
    public int RecomputedArtifacts { get; set; }

    /// <summary>Manifest-declared sha256 for findings.jsonl (null until parsed).</summary>
    public string? DeclaredFindingsSha { get; set; }

    /// <summary>Manifest-declared artifact shas, keyed `artifacts/&lt;name&gt;`.</summary>
    public Dictionary<string, string> DeclaredArtifactShas { get; } = new();

    public bool Ok => Rejects.Count == 0;
}
