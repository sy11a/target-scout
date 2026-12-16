using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace TsDossier;

/// <summary>
/// Trusted-side re-validation of a box bundle (module-contract §3, dossier-ingest
/// spec §Bundle contract). Pure filesystem work: never touches the dossier store.
/// Counts are recomputed here; box-side counts are never trusted.
/// </summary>
public static class BundleReader
{
    public const string FindingsFileName = "findings.jsonl";
    public const string ArtifactsDirName = "artifacts";
    public const string ManifestFileName = "manifest.json";

    /// <summary>finding.v1 vocabulary — grows by spec change, never locally.</summary>
    public static readonly string[] FindingTypes =
    {
        "dns_record", "http_response", "tech_observation", "page_snapshot", "tls_observation", "url_edge",
    };

    private static readonly string[] RecordKeys =
    {
        "type", "subject", "observed_at", "value", "locator", "confidence", "evidence", "source_tool", "source_version",
    };

    private static readonly string[] EvidenceKeys = { "blob_sha", "media_type", "bytes" };

    private const int SubjectCap = 512;
    private const int ValueCap = 4096;
    private const int LocatorCap = 1024;
    private const string UtcFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'";

    private static readonly JsonDocumentOptions JsonOpts = new()
    {
        AllowDuplicateProperties = false,
        CommentHandling = JsonCommentHandling.Disallow,
        MaxDepth = 32,
    };

    public static string Sha256Hex(byte[] data) =>
        Convert.ToHexStringLower(SHA256.HashData(data));

    public static bool TryUtc(string s, out DateTime dt)
    {
        return DateTime.TryParseExact(
            s, UtcFormat, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out dt);
    }

    public static string NowUtc() =>
        DateTime.UtcNow.ToString(UtcFormat, CultureInfo.InvariantCulture);

    /// <summary>Reads and validates the bundle. Fatal (exit 2) short-circuits; rejects accumulate (exit 1).</summary>
    public static BundleReport Read(string bundleDir)
    {
        var report = new BundleReport();
        var manifestPath = Path.Combine(bundleDir, ManifestFileName);
        if (!File.Exists(manifestPath))
        {
            report.Fatal = "manifest_missing";
            return report;
        }

        if (!IsRegularFileNoFollow(manifestPath))
        {
            report.Rejects.Add(new Reject("not_regular_file", ManifestFileName));
            return report;
        }

        byte[] manifestBytes;
        try
        {
            manifestBytes = File.ReadAllBytes(manifestPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Permission errors raise UnauthorizedAccessException, which is NOT
            // an IOException (L1 review round 3); same for the artifact/findings
            // reads below. Both mean "the box handed us an unreadable file".
            report.Fatal = "manifest_unreadable";
            return report;
        }

        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(manifestBytes, JsonOpts);
        }
        catch (JsonException)
        {
            report.Fatal = "manifest_invalid_json";
            return report;
        }

        using (doc)
        {
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                report.Fatal = "manifest_invalid_json";
                return report;
            }

            ParseManifest(doc.RootElement, report, Encoding.UTF8.GetString(manifestBytes), Sha256Hex(manifestBytes));
            if (report.Fatal is not null || report.Rejects.Count > 0)
            {
                return report;
            }

            ReadArtifacts(bundleDir, report);
            if (report.Fatal is not null)
            {
                return report;
            }

            // findings.jsonl already rejected in the pre-flight: skip parsing
            // entirely rather than re-reading it.
            if (report.Rejects.Exists(static r => r.Reason == "not_regular_file" && r.Where == FindingsFileName))
            {
                return report;
            }

            ReadFindings(bundleDir, report);
            return report;
        }
    }

    // ---- manifest ----

    private static void ParseManifest(JsonElement root, BundleReport report, string rawJson, string bundleSha)
    {
        var rej = report.Rejects;
        void Fail(string reason, string where) => rej.Add(new Reject(reason, where));

        var seen = new HashSet<string>();
        foreach (var prop in root.EnumerateObject())
        {
            if (!IsManifestKey(prop.Name))
            {
                Fail("unknown_key", "$." + prop.Name);
            }
            else
            {
                seen.Add(prop.Name);
            }
        }

        string GetString(string key)
        {
            if (!root.TryGetProperty(key, out var e))
            {
                Fail("missing_key", "$." + key);
                return string.Empty;
            }

            if (e.ValueKind != JsonValueKind.String)
            {
                Fail("bad_value", "$." + key);
                return string.Empty;
            }

            var s = e.GetString()!;
            if (s.Length == 0)
            {
                Fail("bad_value", "$." + key);
                return string.Empty;
            }

            if (HasControlChar(s))
            {
                Fail("control_char", "$." + key);
                return string.Empty;
            }

            return s;
        }

        var module = GetString("module");
        var moduleVersion = GetString("module_version");
        var imageDigest = GetString("image_digest");
        var runId = GetString("run_id");
        var configHash = GetString("config_hash");
        var laneFingerprint = GetString("lane_fingerprint");

        var started = GetUtc(root, "started_utc", Fail);
        var finished = GetUtc(root, "finished_utc", Fail);

        int exitCode = 0;
        if (!root.TryGetProperty("exit_code", out var ecEl))
        {
            Fail("missing_key", "$.exit_code");
        }
        else if (ecEl.ValueKind != JsonValueKind.Number || !ecEl.TryGetInt32(out exitCode) || exitCode is < 0 or > 255)
        {
            Fail("bad_value", "$.exit_code");
        }

        var toolVersions = new Dictionary<string, string>();
        if (!root.TryGetProperty("tool_versions", out var tvEl))
        {
            Fail("missing_key", "$.tool_versions");
        }
        else if (tvEl.ValueKind != JsonValueKind.Object)
        {
            Fail("bad_value", "$.tool_versions");
        }
        else
        {
            foreach (var p in tvEl.EnumerateObject())
            {
                if (p.Value.ValueKind != JsonValueKind.String)
                {
                    Fail("bad_value", "$.tool_versions." + p.Name);
                }
                else
                {
                    var v = p.Value.GetString()!;
                    if (v.Length == 0)
                    {
                        Fail("bad_value", "$.tool_versions." + p.Name);
                    }
                    else if (HasControlChar(v))
                    {
                        Fail("control_char", "$.tool_versions." + p.Name);
                    }
                    else
                    {
                        toolVersions[p.Name] = v;
                    }
                }
            }
        }

        // counts: recomputed later against findings/artifacts actually present.
        if (!root.TryGetProperty("counts", out var countsEl))
        {
            Fail("missing_key", "$.counts");
        }
        else if (countsEl.ValueKind != JsonValueKind.Object)
        {
            Fail("bad_value", "$.counts");
        }
        else
        {
            foreach (var name in new[] { "records", "artifacts" })
            {
                if (!countsEl.TryGetProperty(name, out var cEl))
                {
                    Fail("missing_key", "$.counts." + name);
                }
                else if (cEl.ValueKind != JsonValueKind.Number || !cEl.TryGetInt32(out var c) || c < 0)
                {
                    Fail("bad_value", "$.counts." + name);
                }
                else if (name == "records")
                {
                    report.DeclaredRecords = c;
                }
                else
                {
                    report.DeclaredArtifacts = c;
                }
            }

            foreach (var p in countsEl.EnumerateObject())
            {
                if (p.Name is not ("records" or "artifacts"))
                {
                    Fail("unknown_key", "$.counts." + p.Name);
                }
            }
        }

        // sha256 map: findings.jsonl + every artifact file.
        string? declaredFindingsSha = null;
        if (!root.TryGetProperty("sha256", out var shaEl))
        {
            Fail("missing_key", "$.sha256");
        }
        else if (shaEl.ValueKind != JsonValueKind.Object)
        {
            Fail("bad_value", "$.sha256");
        }
        else
        {
            foreach (var p in shaEl.EnumerateObject())
            {
                if (p.Name == FindingsFileName)
                {
                    declaredFindingsSha = CheckDeclaredSha(p, Fail, "$.sha256[\"" + FindingsFileName + "\"]");
                }
                else if (p.Name.StartsWith(ArtifactsDirName + "/", StringComparison.Ordinal))
                {
                    var sha = CheckDeclaredSha(p, Fail, "$.sha256[\"" + p.Name + "\"]");
                    if (sha is not null)
                    {
                        report.DeclaredArtifactShas[p.Name] = sha;
                    }
                }
                else
                {
                    Fail("unknown_key", "$.sha256[\"" + p.Name + "\"]");
                }
            }

            if (declaredFindingsSha is null)
            {
                Fail("missing_key", "$.sha256[\"" + FindingsFileName + "\"]");
            }
        }

        if (rej.Count > 0)
        {
            return;
        }

        report.Manifest = new ManifestData(
            module, moduleVersion, imageDigest, runId, started, finished, exitCode,
            toolVersions, configHash, laneFingerprint, rawJson, bundleSha);
        report.DeclaredFindingsSha = declaredFindingsSha;
    }

    private static string? CheckDeclaredSha(JsonProperty p, Action<string, string> fail, string where)
    {
        if (p.Value.ValueKind != JsonValueKind.String)
        {
            fail("bad_value", where);
            return null;
        }

        var s = p.Value.GetString()!;
        if (s.Length == 64 && IsLowerHex(s))
        {
            return s;
        }

        fail("bad_value", where);
        return null;
    }

    private static DateTime GetUtc(JsonElement root, string key, Action<string, string> fail)
    {
        if (!root.TryGetProperty(key, out var e))
        {
            fail("missing_key", "$." + key);
            return default;
        }

        if (e.ValueKind == JsonValueKind.String && TryUtc(e.GetString()!, out var dt))
        {
            return dt;
        }

        fail("bad_utc", "$." + key);
        return default;
    }

    private static bool IsManifestKey(string key)
    {
        return key is "module" or "module_version" or "image_digest" or "run_id" or "started_utc"
            or "finished_utc" or "exit_code" or "tool_versions" or "config_hash" or "lane_fingerprint"
            or "counts" or "sha256";
    }

    // ---- artifacts ----

    private static void ReadArtifacts(string bundleDir, BundleReport report)
    {
        var rej = report.Rejects;
        var artifactsDir = Path.Combine(bundleDir, ArtifactsDirName);
        if (!Directory.Exists(artifactsDir))
        {
            report.Fatal = "bundle_missing_artifacts";
            return;
        }

        if (!IsRegularFileNoFollow(artifactsDir) && IsSymlinkNoFollow(artifactsDir))
        {
            // A symlinked artifacts/ dir makes every entry live outside the bundle.
            rej.Add(new Reject("not_regular_file", ArtifactsDirName));
            return;
        }

        var declared = report.DeclaredArtifactShas;
        List<FileSystemInfo> names;
        try
        {
            names = new DirectoryInfo(artifactsDir)
                .EnumerateFileSystemInfos()
                .OrderBy(static f => f.Name, StringComparer.Ordinal)
                .ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Enumeration is lazy: the permission fault surfaces here, not at
            // Directory.Exists above. Whole-directory case → fatal (exit 2).
            report.Fatal = "artifacts_unreadable";
            return;
        }

        // Pre-flight at the earliest enumeration point, BEFORE any byte is read:
        // findings.jsonl must also be a regular file. ReadAllBytes on a FIFO
        // blocks forever and on a symlink to /dev/zero OOMs; hashing a symlinked
        // host file leaks content before rejection.
        var findingsPath = Path.Combine(bundleDir, FindingsFileName);
        var findingsRejected = File.Exists(findingsPath) && !IsRegularFileNoFollow(findingsPath);
        if (findingsRejected)
        {
            rej.Add(new Reject("not_regular_file", FindingsFileName));
        }

        var fileCount = 0;
        foreach (var entry in names)
        {
            var key = ArtifactsDirName + "/" + entry.Name;
            if (!IsRegularFileNoFollow(entry.FullName))
            {
                // Symlink (host-file smuggling) or special file (FIFO/device: hang, OOM).
                rej.Add(new Reject("not_regular_file", key));
                continue;
            }

            if (entry is DirectoryInfo)
            {
                rej.Add(new Reject("unmapped_artifact", key));
                continue;
            }

            fileCount++;
            byte[] bytes;
            try
            {
                bytes = File.ReadAllBytes(entry.FullName);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                rej.Add(new Reject("unreadable_artifact", key));
                continue;
            }

            var actual = Sha256Hex(bytes);
            if (!declared.TryGetValue(key, out var expected))
            {
                rej.Add(new Reject("unmapped_artifact", key));
                continue;
            }

            if (expected != actual)
            {
                rej.Add(new Reject("sha_mismatch", key));
                continue;
            }

            report.Artifacts.Add(new ArtifactFile(entry.Name, actual, bytes.Length, entry.FullName));
        }

        foreach (var key in declared.Keys)
        {
            if (!names.Any(n => ArtifactsDirName + "/" + n.Name == key))
            {
                rej.Add(new Reject("unknown_key", "$.sha256[\"" + key + "\"]"));
            }
        }

        report.RecomputedArtifacts = fileCount;
        if (report.RecomputedArtifacts != report.DeclaredArtifacts)
        {
            rej.Add(new Reject("count_mismatch", "$.counts.artifacts"));
        }

        // findings.jsonl hash against the manifest map.
        if (report.DeclaredFindingsSha is not null && !findingsRejected)
        {
            byte[] findingsBytes;
            try
            {
                findingsBytes = File.ReadAllBytes(findingsPath);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                report.Fatal = "bundle_missing_findings";
                return;
            }

            if (Sha256Hex(findingsBytes) != report.DeclaredFindingsSha)
            {
                rej.Add(new Reject("sha_mismatch", FindingsFileName));
            }
        }
    }

    // ---- findings.jsonl ----

    private static void ReadFindings(string bundleDir, BundleReport report)
    {
        var rej = report.Rejects;
        var findingsPath = Path.Combine(bundleDir, FindingsFileName);
        if (!File.Exists(findingsPath))
        {
            report.Fatal = "bundle_missing_findings";
            return;
        }

        if (!IsRegularFileNoFollow(findingsPath))
        {
            rej.Add(new Reject("not_regular_file", FindingsFileName));
            return;
        }

        string[] lines;
        try
        {
            lines = File.ReadAllLines(findingsPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            report.Fatal = "bundle_missing_findings";
            return;
        }

        if (lines.Length > 0 && lines[^1].Length == 0)
        {
            lines = lines[..^1]; // final newline is not a record
        }

        report.RecomputedRecords = lines.Length;
        if (report.RecomputedRecords != report.DeclaredRecords)
        {
            rej.Add(new Reject("count_mismatch", "$.counts.records"));
        }

        // Identical content in two artifact files is legal (one blob, two
        // findings linking the same sha) — ToDictionary would throw
        // ArgumentException on the duplicate key (L1 review round 3). Dedupe:
        // both records resolve to the same ArtifactFile entry.
        var artifactBySha = new Dictionary<string, ArtifactFile>();
        foreach (var artifact in report.Artifacts)
        {
            artifactBySha.TryAdd(artifact.Sha256, artifact);
        }
        for (var i = 0; i < lines.Length; i++)
        {
            var line = lines[i];
            var idx = i + 1;
            var before = rej.Count;
            var rec = ParseRecord(line, idx, before, rej);
            if (rej.Count != before || rec is null)
            {
                continue;
            }

            // Cross-checks against actual artifact content (never trusted from the box).
            if (!artifactBySha.TryGetValue(rec.Evidence.BlobSha, out var artifact))
            {
                rej.Add(new Reject("sha_mismatch", $"findings.jsonl[{idx}].evidence.blob_sha"));
                continue;
            }

            if (rec.Evidence.Bytes != artifact.Bytes)
            {
                rej.Add(new Reject("bytes_mismatch", $"findings.jsonl[{idx}].evidence.bytes"));
                continue;
            }

            report.Records.Add(rec);
        }
    }

    private static FindingRecord? ParseRecord(string line, int idx, int before, List<Reject> rej)
    {
        void Fail(string reason, string where) => rej.Add(new Reject(reason, where));

        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(line, JsonOpts);
        }
        catch (JsonException)
        {
            Fail("invalid_json", $"findings.jsonl[{idx}]");
            return null;
        }

        using (doc)
        {
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                Fail("invalid_json", $"findings.jsonl[{idx}]");
                return null;
            }

            var root = doc.RootElement;
            var keys = new HashSet<string>();
            foreach (var p in root.EnumerateObject())
            {
                if (!RecordKeys.Contains(p.Name))
                {
                    Fail("unknown_key", $"findings.jsonl[{idx}].{p.Name}");
                }
                else
                {
                    keys.Add(p.Name);
                }
            }

            foreach (var k in RecordKeys)
            {
                if (!keys.Contains(k))
                {
                    Fail("missing_key", $"findings.jsonl[{idx}].{k}");
                }
            }

            string GetStr(string field, int cap)
            {
                if (!keys.Contains(field))
                {
                    return string.Empty;
                }

                var el = root.GetProperty(field);
                if (el.ValueKind != JsonValueKind.String)
                {
                    Fail("bad_value", $"findings.jsonl[{idx}].{field}");
                    return string.Empty;
                }

                var s = el.GetString()!;
                if (s.Length == 0)
                {
                    Fail("bad_value", $"findings.jsonl[{idx}].{field}");
                    return string.Empty;
                }

                if (HasControlChar(s))
                {
                    Fail("control_char", $"findings.jsonl[{idx}].{field}");
                    return string.Empty;
                }

                if (s.Length > cap)
                {
                    Fail("oversize_" + field, $"findings.jsonl[{idx}].{field}");
                    return string.Empty;
                }

                return s;
            }

            var type = GetStr("type", SubjectCap);
            var knownType = type.Length > 0 && !FindingTypes.Contains(type);
            if (knownType)
            {
                Fail("unknown_type", $"findings.jsonl[{idx}].type");
                type = string.Empty;
            }

            var subject = GetStr("subject", SubjectCap);
            var value = GetStr("value", ValueCap);
            var locator = GetStr("locator", LocatorCap);
            var sourceTool = GetStr("source_tool", SubjectCap);
            var sourceVersion = GetStr("source_version", SubjectCap);

            // observed_at: strict UTC.
            string observedAt = string.Empty;
            DateTime observedDt = default;
            if (keys.Contains("observed_at"))
            {
                var el = root.GetProperty("observed_at");
                if (el.ValueKind == JsonValueKind.String && TryUtc(el.GetString()!, out observedDt))
                {
                    observedAt = el.GetString()!;
                }
                else
                {
                    Fail("bad_utc", $"findings.jsonl[{idx}].observed_at");
                }
            }

            // confidence in [0,1].
            double confidence = 0;
            if (keys.Contains("confidence"))
            {
                var el = root.GetProperty("confidence");
                if (el.ValueKind == JsonValueKind.Number && el.TryGetDouble(out confidence)
                    && !double.IsNaN(confidence) && confidence is >= 0 and <= 1)
                {
                    // ok
                }
                else
                {
                    Fail("confidence_range", $"findings.jsonl[{idx}].confidence");
                }
            }

            // evidence{blob_sha, media_type, bytes} — exact key set.
            string blobSha = string.Empty;
            string mediaType = string.Empty;
            long blobBytes = 0;
            if (!keys.Contains("evidence"))
            {
                // missing_key already emitted
            }
            else
            {
                var ev = root.GetProperty("evidence");
                if (ev.ValueKind != JsonValueKind.Object)
                {
                    Fail("bad_value", $"findings.jsonl[{idx}].evidence");
                }
                else
                {
                    var evKeys = new HashSet<string>();
                    foreach (var p in ev.EnumerateObject())
                    {
                        if (!EvidenceKeys.Contains(p.Name))
                        {
                            Fail("unknown_key", $"findings.jsonl[{idx}].evidence.{p.Name}");
                        }
                        else
                        {
                            evKeys.Add(p.Name);
                        }
                    }

                    foreach (var k in EvidenceKeys)
                    {
                        if (!evKeys.Contains(k))
                        {
                            Fail("missing_key", $"findings.jsonl[{idx}].evidence.{k}");
                        }
                    }

                    if (evKeys.Contains("blob_sha"))
                    {
                        var el = ev.GetProperty("blob_sha");
                        if (el.ValueKind == JsonValueKind.String && el.GetString() is { } bs
                            && bs.Length == 64 && IsLowerHex(bs))
                        {
                            blobSha = bs;
                        }
                        else
                        {
                            Fail("bad_value", $"findings.jsonl[{idx}].evidence.blob_sha");
                        }
                    }

                    if (evKeys.Contains("media_type"))
                    {
                        var el = ev.GetProperty("media_type");
                        if (el.ValueKind == JsonValueKind.String && el.GetString() is { } mt
                            && mt.Length > 0 && !HasControlChar(mt))
                        {
                            mediaType = mt;
                        }
                        else
                        {
                            Fail("bad_value", $"findings.jsonl[{idx}].evidence.media_type");
                        }
                    }

                    if (evKeys.Contains("bytes"))
                    {
                        var el = ev.GetProperty("bytes");
                        if (el.ValueKind == JsonValueKind.Number && el.TryGetInt64(out var b) && b > 0)
                        {
                            blobBytes = b;
                        }
                        else
                        {
                            Fail("bad_value", $"findings.jsonl[{idx}].evidence.bytes");
                        }
                    }
                }
            }

            // Record-local check (not the shared list): earlier rejections, e.g. a
            // manifest count mismatch, must not skip this record's own validation
            // and swallow its rejects (spec §rejection taxonomy lists each one).
            if (rej.Count != before)
            {
                return null;
            }

            // subject must normalize as URL/hostname unless page_snapshot (page refs).
            var normalized = subject;
            if (type != "page_snapshot")
            {
                var n = Normalizer.NormalizeSubject(subject);
                if (n is null)
                {
                    Fail("bad_subject", $"findings.jsonl[{idx}].subject");
                    return null;
                }

                normalized = n;
            }

            return new FindingRecord(
                type, subject, normalized, observedAt, value, locator, confidence,
                new EvidenceClaim(blobSha, mediaType, blobBytes), sourceTool, sourceVersion, idx);
        }
    }

    private static bool IsLowerHex(string s)
    {
        foreach (var c in s)
        {
            var ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!ok)
            {
                return false;
            }
        }

        return true;
    }

    private static bool HasControlChar(string s)
    {
        foreach (var c in s)
        {
            if (char.IsControl(c))
            {
                return true;
            }
        }

        return false;
    }

    // ---- FIX-a: never open a bundle entry that is not a plain regular file ----
    // A symlink hands the blob store a host file outside the bundle; a FIFO or
    // device hangs the ingest or exhausts memory. lstat (no-follow) decides the
    // entry's type before anything is opened. Linux x86-64 `struct stat` layout;
    // non-Linux falls back to managed reparse-point detection (best effort).

    private const uint SIfmt = 0xF000;
    private const uint SIfreg = 0x8000;
    private const uint SIflnk = 0xA000;

    [StructLayout(LayoutKind.Sequential)]
    private struct LinuxStat
    {
        public ulong st_dev;
        public ulong st_ino;
        public ulong st_nlink;
        public uint st_mode;
        public uint st_uid;
        public uint st_gid;
        public uint __pad0;
        public ulong st_rdev;
        public long st_size;
        public long st_blksize;
        public long st_blocks;
        public long st_atime;
        public ulong st_atime_nsec;
        public long st_mtime;
        public ulong st_mtime_nsec;
        public long st_ctime;
        public ulong st_ctime_nsec;
        public long __unused1;
        public long __unused2;
        public long __unused3;
    }

    [DllImport("libc", SetLastError = true, ExactSpelling = true)]
    private static extern int lstat([MarshalAs(UnmanagedType.LPUTF8Str)] string path, ref LinuxStat buf);

    private static uint ModeNoFollow(string path)
    {
        if (!OperatingSystem.IsLinux())
        {
            var fi = new FileInfo(path);
            return fi.Exists && fi.LinkTarget is null ? SIfreg : 0;
        }

        var st = default(LinuxStat);
        return lstat(path, ref st) == 0 ? st.st_mode : 0;
    }

    /// <summary>True only if the entry is a real regular file (symlinks are not followed).</summary>
    public static bool IsRegularFileNoFollow(string path) =>
        (ModeNoFollow(path) & SIfmt) == SIfreg;

    /// <summary>True if the entry itself is a symlink (never follows the link).</summary>
    public static bool IsSymlinkNoFollow(string path) =>
        (ModeNoFollow(path) & SIfmt) == SIflnk;
}

