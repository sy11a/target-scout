using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using TsDossier;

namespace TsDossier.Tests;

/// <summary>
/// Builds synthetic bundles in temp dirs. All fixture data is synthetic
/// (example.com, RFC 5737 addresses, fictional ids) — leak wall absolute.
/// </summary>
public sealed class BundleFactory
{
    public sealed class ArtifactDef
    {
        public string Name = "";
        public byte[] Content = [];
        public string MediaType = "text/plain";
    }

    public sealed class FindingDef
    {
        public string Type = "dns_record";
        public string Subject = "example.com";
        public string ObservedAt = "2026-12-01T10:00:00Z";
        public string Value = "203.0.113.10";
        public string Locator = "answer[0]";
        public double Confidence = 0.8;
        public string ArtifactName = "";
        public string? BlobShaOverride;
        public long? BytesOverride;
        public string? MediaTypeOverride;
        public string SourceTool = "probe-fixture";
        public string SourceVersion = "0.1.0";
    }

    public List<ArtifactDef> Artifacts { get; } = new();
    public List<FindingDef> Findings { get; } = new();
    public string Module = "fixture-scout";
    public string ModuleVersion = "0.1.0";
    public string ImageDigest = "sha256:" + new string('1', 64);
    public string RunId = "run-0001";
    public string StartedUtc = "2026-12-01T10:00:00Z";
    public string FinishedUtc = "2026-12-01T10:05:00Z";
    public int ExitCode = 0;
    public string ConfigHash = "cfg-0001";
    public string LaneFingerprint = "lane-0001";
    public int? ForceRecordCount;
    public int? ForceArtifactCount;
    public string? ExtraManifestKey;
    public string? RawManifestOverride;

    /// <summary>A clean two-record, two-artifact bundle.</summary>
    public static BundleFactory Good()
    {
        var f = new BundleFactory();
        var resp = Encoding.UTF8.GetBytes("synthetic http body for example.com fixture\n");
        var dns = Encoding.UTF8.GetBytes("A example.com. 203.0.113.10\n");
        f.Artifacts.Add(new ArtifactDef { Name = "resp-001.txt", Content = resp });
        f.Artifacts.Add(new ArtifactDef { Name = "dns-001.txt", Content = dns });
        f.Findings.Add(new FindingDef
        {
            Type = "http_response",
            Subject = "https://example.com/page",
            ObservedAt = "2026-12-01T10:00:00Z",
            Value = "200 OK",
            Locator = "response[0]",
            Confidence = 0.9,
            ArtifactName = "resp-001.txt",
            MediaTypeOverride = "text/plain",
        });
        f.Findings.Add(new FindingDef
        {
            Type = "dns_record",
            Subject = "example.com",
            Value = "203.0.113.10",
            Locator = "answer[0]",
            Confidence = 0.8,
            ArtifactName = "dns-001.txt",
        });
        return f;
    }

    public void Write(string dir)
    {
        Directory.CreateDirectory(Path.Combine(dir, "artifacts"));
        if (RawManifestOverride is not null)
        {
            File.WriteAllText(Path.Combine(dir, "manifest.json"), RawManifestOverride);
            File.WriteAllLines(Path.Combine(dir, "findings.jsonl"), Findings.Select(SerializeFinding));
            foreach (var a in Artifacts)
            {
                File.WriteAllBytes(Path.Combine(dir, "artifacts", a.Name), a.Content);
            }

            return;
        }

        var artifactDefs = Artifacts.ToDictionary(a => a.Name);
        var findingLines = Findings.Select(f => SerializeFinding(f, artifactDefs)).ToList();
        File.WriteAllLines(Path.Combine(dir, "findings.jsonl"), findingLines);
        foreach (var a in Artifacts)
        {
            File.WriteAllBytes(Path.Combine(dir, "artifacts", a.Name), a.Content);
        }

        var shaMap = new JsonObject
        {
            ["findings.jsonl"] = Sha256Hex(File.ReadAllBytes(Path.Combine(dir, "findings.jsonl"))),
        };
        foreach (var a in Artifacts)
        {
            shaMap[$"artifacts/{a.Name}"] = Sha256Hex(a.Content);
        }

        var manifest = new JsonObject
        {
            ["module"] = Module,
            ["module_version"] = ModuleVersion,
            ["image_digest"] = ImageDigest,
            ["run_id"] = RunId,
            ["started_utc"] = StartedUtc,
            ["finished_utc"] = FinishedUtc,
            ["exit_code"] = ExitCode,
            ["tool_versions"] = new JsonObject { ["probe-fixture"] = "0.1.0" },
            ["config_hash"] = ConfigHash,
            ["lane_fingerprint"] = LaneFingerprint,
            ["counts"] = new JsonObject
            {
                ["records"] = ForceRecordCount ?? Findings.Count,
                ["artifacts"] = ForceArtifactCount ?? Artifacts.Count,
            },
            ["sha256"] = shaMap,
        };
        if (ExtraManifestKey is not null)
        {
            manifest[ExtraManifestKey] = "unexpected";
        }

        File.WriteAllText(Path.Combine(dir, "manifest.json"), manifest.ToJsonString());
    }

    private static string SerializeFinding(FindingDef f) =>
        SerializeFinding(f, new Dictionary<string, ArtifactDef>());

    private static string SerializeFinding(FindingDef f, Dictionary<string, ArtifactDef> artifacts)
    {
        string blobSha;
        long bytes;
        if (artifacts.TryGetValue(f.ArtifactName, out var a))
        {
            blobSha = f.BlobShaOverride ?? Sha256Hex(a.Content);
            bytes = f.BytesOverride ?? a.Content.Length;
        }
        else
        {
            blobSha = f.BlobShaOverride ?? new string('0', 64);
            bytes = f.BytesOverride ?? 1;
        }

        var ev = new JsonObject
        {
            ["blob_sha"] = blobSha,
            ["media_type"] = f.MediaTypeOverride ?? artifacts.GetValueOrDefault(f.ArtifactName)?.MediaType ?? "text/plain",
            ["bytes"] = bytes,
        };
        var o = new JsonObject
        {
            ["type"] = f.Type,
            ["subject"] = f.Subject,
            ["observed_at"] = f.ObservedAt,
            ["value"] = f.Value,
            ["locator"] = f.Locator,
            ["confidence"] = f.Confidence,
            ["evidence"] = ev,
            ["source_tool"] = f.SourceTool,
            ["source_version"] = f.SourceVersion,
        };
        return o.ToJsonString();
    }

    public static string Sha256Hex(byte[] data) => Convert.ToHexStringLower(SHA256.HashData(data));

    public static string Sha256File(string path) => Sha256Hex(File.ReadAllBytes(path));
}
