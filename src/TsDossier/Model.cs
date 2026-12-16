namespace TsDossier;

/// <summary>One rejected record or bundle element. Printed verbatim: `reject: &lt;reason&gt; @ &lt;where&gt;`.</summary>
public sealed record Reject(string Reason, string Where)
{
    public override string ToString() => $"reject: {Reason} @ {Where}";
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
