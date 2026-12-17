using Xunit;

namespace TsBoxBroker.Tests;

/// <summary>Tier 1 — names, contracts, fragments, CLI exit codes. No podman.</summary>
public sealed class NamesTests
{
    [Fact]
    public void Names_are_deterministic_and_prefixed()
    {
        Assert.Equal("tsb-r1-net", Names.Net("r1"));
        Assert.Equal("tsb-r1-mitm", Names.Mitm("r1"));
        Assert.Equal("tsb-r1-canary", Names.Canary("r1"));
        Assert.Equal("tsb-r1", Names.Table("r1"));
        Assert.Equal("tsb-r1-chain", Names.Chain("r1"));
        // same id twice = same everything (stateless-by-naming contract)
        for (var i = 0; i < 5; i++)
        {
            Assert.Equal(Names.Subnet("run-abc"), Names.Subnet("run-abc"));
            Assert.Equal(Names.SubnetOctet("run-abc"), Names.SubnetOctet("run-abc"));
            Assert.Equal(Names.MitmIp("run-abc"), Names.MitmIp("run-abc"));
            Assert.Equal(Names.Gateway("run-abc"), Names.Gateway("run-abc"));
        }
    }

    [Fact]
    public void Subnet_is_in_the_1066_block_and_valid()
    {
        var subnet = Names.Subnet("some-run");
        Assert.Matches("^10\\.66\\.(\\d+)\\.0/24$", subnet);
        var octet = int.Parse(subnet.Split('.')[2]);
        Assert.InRange(octet, 1, 254);
        Assert.Equal("10.66." + octet + ".1", Names.Gateway("some-run"));
        Assert.Equal("10.66." + octet + ".2", Names.MitmIp("some-run"));
    }

    [Fact]
    public void Different_ids_can_yield_different_subnets_via_shift()
    {
        // shift scan must MOVE the subnet (first-free pick)
        var a = Names.Subnet("shift-test-a", 0);
        var b = Names.Subnet("shift-test-a", 1);
        Assert.NotEqual(a, b);
    }

    [Theory]
    [InlineData("run-1")]
    [InlineData("a")]
    [InlineData("abc_123")]
    [InlineData("a-b-c")]
    public void Valid_run_ids(string id) => Assert.True(Names.ValidRunId(id));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("-lead")]
    [InlineData("trail-")]
    [InlineData("dou--ble")]
    [InlineData("dou__ble")]
    [InlineData("has space")]
    [InlineData("semi;colon")]
    [InlineData("quote'")]
    [InlineData("$env")]
    [InlineData("back`tick")]
    [InlineData("new\nline")]
    [InlineData("../../etc")]
    public void Invalid_run_ids_are_rejected(string? id) =>
        Assert.False(Names.ValidRunId(id));

    [Fact]
    public void Overlong_run_id_rejected()
    {
        Assert.False(Names.ValidRunId(new string('a', 65)));
        Assert.True(Names.ValidRunId(new string('a', 64)));
    }

    [Fact]
    public void Panic_chain_is_global_and_fixed() =>
        Assert.Equal("tsb-panic", Names.PanicChain);
}

public sealed class ContractTests
{
    private static string Fixture(string name) =>
        Path.Combine(AppContext.BaseDirectory, "fixtures", name);

    [Fact]
    public void Parses_the_synthetic_httpx_contract()
    {
        var (c, err) = Contracts.Load(Fixture("contract-httpx.yaml"));
        Assert.Null(err);
        Assert.NotNull(c);
        Assert.Equal("httpx-probe", c!.Id);
        Assert.StartsWith("registry.local/ts/httpx@sha256:", c.Image);
        Assert.Equal("egress-only", c.NetworkCapability);
        Assert.Equal("passive", c.RiskMode);
        Assert.Equal(5000, c.EgressReqs);
        Assert.Equal(200L * 1024 * 1024, c.EgressBytes);
        Assert.Equal(128, c.Pids);
        Assert.Equal("512Mi", c.Mem);
        Assert.Equal("1", c.Cpu);
        Assert.Equal("/job/in", c.InMount);
        Assert.Equal("/job/out/artifacts", c.OutMount);
        Assert.Equal("5000,200Mi", c.EgressBudget);
    }

    [Fact]
    public void Missing_contract_is_config_error()
    {
        var (c, err) = Contracts.Load("/nonexistent/contract.yaml");
        Assert.Null(c);
        Assert.Equal("contract_not_found", err);
    }

    private static string WriteTmp(string body)
    {
        var p = Path.Combine(Path.GetTempPath(), "tsb-test-" + Guid.NewGuid().ToString("N") + ".yaml");
        File.WriteAllText(p, body);
        return p;
    }

    [Fact]
    public void Network_none_is_out_of_the_v1_lane_shape()
    {
        var p = WriteTmp("id: m1\nversion: 1\nimage: img\ncapabilities:\n  network: none\nrisk:\n  mode: passive\n");
        var (c, err) = Contracts.Load(p);
        Assert.Null(c);
        Assert.Equal("contract_bad_network_capability", err);
        File.Delete(p);
    }

    [Fact]
    public void Active_risk_is_sealed_until_slotctl_authority()
    {
        var p = WriteTmp("id: m1\nversion: 1\nimage: img\ncapabilities:\n  network: egress-only\nrisk:\n  mode: active\n");
        var (c, err) = Contracts.Load(p);
        Assert.Null(c);
        Assert.Equal("contract_risk_mode_not_passive", err);
        File.Delete(p);
    }

    [Theory]
    [InlineData("resources:\n  egress: { reqs: 0, bytes: 200Mi }", "contract_bad_egress_budget")]
    [InlineData("resources:\n  egress: { reqs: 10, bytes: notanumber }", "contract_bad_egress_budget")]
    [InlineData("resources:\n  egress: { reqs: -1, bytes: 200Mi }", "contract_bad_egress_budget")]
    public void Bad_budget_fails_closed(string extra, string expected)
    {
        var p = WriteTmp(
            "id: m1\nversion: 1\nimage: img\ncapabilities:\n  network: egress-only\nrisk:\n  mode: passive\n"
            + extra + "\n");
        var (c, err) = Contracts.Load(p);
        Assert.Null(c);
        Assert.Equal(expected, err);
        File.Delete(p);
    }

    [Fact]
    public void Missing_id_or_image_fail()
    {
        var p1 = WriteTmp("version: 1\nimage: img\ncapabilities:\n  network: egress-only\nrisk:\n  mode: passive\n");
        Assert.Equal("contract_bad_id", Contracts.Load(p1).Error);
        var p2 = WriteTmp("id: m1\nversion: 1\ncapabilities:\n  network: egress-only\nrisk:\n  mode: passive\n");
        Assert.Equal("contract_bad_image", Contracts.Load(p2).Error);
        File.Delete(p1);
        File.Delete(p2);
    }

    [Fact]
    public void Bytes_suffixes()
    {
        Assert.Equal(1024L, Yaml.Bytes("1Ki"));
        Assert.Equal(1024L * 1024, Yaml.Bytes("1Mi"));
        Assert.Equal(1024L * 1024 * 1024, Yaml.Bytes("1GiB"));
        Assert.Equal(1000L * 1000, Yaml.Bytes("1M"));
        Assert.Equal(42L, Yaml.Bytes("42"));
        Assert.Null(Yaml.Bytes("12Xi"));
        Assert.Null(Yaml.Bytes("Mi"));
        Assert.Null(Yaml.Bytes(null));
    }
}

public sealed class FragmentTests
{
    private static Contracts.Contract Example() =>
        new("httpx-probe",
            "registry.local/ts/httpx@sha256:" + new string('0', 64),
            "egress-only", "passive", "1", "512Mi", 128, 5000, 200 * 1024 * 1024,
            "/job/in", "/job/out", "5000,200Mi");

    [Fact]
    public void Fragment_is_literal_and_lane_bound()
    {
        var frag = Fragment.Emit(Example(), "run-7", "/jobdirs/run-7", "http://10.66.9.2:8080");
        Assert.Contains("network: tsb-run-7-net", frag);
        Assert.Contains("TS_LANE: http://10.66.9.2:8080", frag);
        Assert.Contains("TS_RUN_ID: run-7", frag);
        Assert.Contains("TS_JOBDIR: /jobdirs/run-7", frag);
        Assert.Contains("TS_BUDGET: 5000,200Mi", frag);
    }

    [Fact]
    public void Fragment_carries_the_contract_mounts_and_hardening()
    {
        var frag = Fragment.Emit(Example(), "run-7", "/jobdirs/run-7", "http://10.66.9.2:8080");
        Assert.Contains("/jobdirs/run-7/in:/job/in:ro", frag);
        Assert.Contains("/jobdirs/run-7/out:/job/out:rw", frag);
        Assert.Contains("--cap-drop=ALL", frag);
        Assert.Contains("--read-only", frag);
        Assert.Contains("--pids-limit=128", frag);
        Assert.Contains("--memory=512Mi", frag);
        Assert.Contains("--cpus=1", frag);
    }

    [Fact]
    public void Verdict_mount_is_NEVER_in_the_fragment()
    {
        // D8 / module-contract §2: broker-owned verdict mount, module: NO mount
        var frag = Fragment.Emit(Example(), "run-7", "/jobdirs/run-7", "http://10.66.9.2:8080");
        Assert.DoesNotContain("verdict", frag);
    }

    [Fact]
    public void Fragment_has_no_templates()
    {
        // runtime-filling law: everything literal, filled at provision time
        var frag = Fragment.Emit(Example(), "run-7", "/jobdirs/run-7", "http://10.66.9.2:8080");
        Assert.DoesNotContain("{{", frag);
        Assert.DoesNotContain("}}", frag);
    }

    [Fact]
    public void Fragment_records_lane_profile()
    {
        var full = Fragment.Emit(Example(), "run-7", "/j", "http://10.66.9.2:8080");
        Assert.Contains("# lane profile: full-audit", full);
        var meta = Fragment.Emit(Example(), "run-7", "/j", "http://10.66.9.2:8080",
            "metadata-only");
        Assert.Contains("# lane profile: metadata-only", meta);
    }

    [Fact]
    public void Fragment_carries_no_target_facts()
    {
        // D8: broker state is run-id + contract id only — the fragment's only
        // URL is the lane pointer itself, and no target-derived value appears.
        var frag = Fragment.Emit(Example(), "run-7", "/jobdirs/run-7", "http://10.66.9.2:8080");
        Assert.Equal(1, frag.Split("http://").Length - 1); // only TS_LANE
        Assert.Contains("TS_LANE: http://10.66.9.2:8080", frag);
    }
}

/// <summary>
/// CLI arg/exit-code discipline + the env-config paths. Runs in the
/// serialized desk collection: these tests overwrite the PROCESS env
/// (TSB_VERIFIER / TSB_POLICY) that a concurrent lifecycle provision's
/// in-process Cli.Run would read, and several verbs probe podman.
/// </summary>
[Collection(PodmanDeskCollection.Name)]
public sealed class CliExitCodeTests
{
    [Fact]
    public void Unknown_verb_and_no_args_are_usage()
    {
        Assert.Equal(2, Support.Run("frobnicate").Code);
        Assert.Equal(2, Support.Run().Code);
    }

    [Fact]
    public void Provision_without_required_flags_is_usage()
    {
        Assert.Equal(2, Support.Run("provision").Code);
        Assert.Equal(2, Support.Run("provision", "--contract", "x").Code);
        Assert.Equal(2, Support.Run("provision", "--contract", "x", "--run-id", "r").Code);
        Assert.Equal(2, Support.Run("provision", "--bogus", "x", "--run-id", "r", "--jobdir", "d").Code);
    }

    [Fact]
    public void Teardown_and_status_take_exactly_one_run_id()
    {
        Assert.Equal(2, Support.Run("teardown").Code);
        Assert.Equal(2, Support.Run("teardown", "a", "b").Code);
        Assert.Equal(2, Support.Run("status", "--flag").Code);
    }

    [Theory]
    [InlineData("-lead")]
    [InlineData("bad id")]
    public void Bad_run_id_is_config_error_rejected_early(string runId)
    {
        Assert.Equal(2, Support.Run("teardown", runId).Code);
        Assert.Equal(2, Support.Run("status", runId).Code);
    }

    [Fact]
    public void Status_of_unknown_run_is_absent_not_an_error()
    {
        var (code, @out, _) = Support.Run("status", "never-provisioned-run");
        // absent lanes are a status answer, not a failure
        Assert.Equal(0, code);
        Assert.Contains("status: absent", @out);
    }

    [Fact]
    public void Gc_bad_duration_is_config_error()
    {
        Assert.Equal(2, Support.Run("gc", "--older-than", "nope").Code);
        Assert.Equal(2, Support.Run("gc", "--older-than", "").Code);
    }

    [Fact]
    public void Panic_requires_explicit_arm_or_disarm()
    {
        Assert.Equal(2, Support.Run("panic").Code);
        Assert.Equal(2, Support.Run("panic", "--deploy").Code);
    }

    [Fact]
    public void Provision_without_verifier_is_config_error()
    {
        Environment.SetEnvironmentVariable("TSB_VERIFIER", null);
        var (code, _, err) = Support.Run("provision",
            "--contract", Path.Combine(AppContext.BaseDirectory, "fixtures", "contract-httpx.yaml"),
            "--run-id", "verifier-less", "--jobdir", Path.Combine(Path.GetTempPath(), "tsb-vl"));
        Assert.Equal(2, code);
        Assert.Contains("TSB_VERIFIER", err);
    }

    [Fact]
    public void Provision_with_unallow_listed_module_is_slotctl_refusal()
    {
        var dir = Path.Combine(Path.GetTempPath(), "tsb-policy-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var socket = Path.Combine(dir, "slotctl.sock");
        File.WriteAllText(socket, "");
        if (OperatingSystem.IsLinux())
        {
            File.SetUnixFileMode(socket, (UnixFileMode)384); // 0o600
        }
        Support.WritePolicy(dir, socket, "other-module");
        Environment.SetEnvironmentVariable("TSB_VERIFIER", "http://192.0.2.10:8099");
        var contract = WriteContract(dir, "httpx-probe");
        var (code, _, err) = Support.Run("provision",
            "--contract", contract, "--run-id", "refused-run", "--jobdir", dir);
        Assert.Equal(1, code);
        Assert.Contains("slotctl refused", err);
        Environment.SetEnvironmentVariable("TSB_POLICY", null);
        Directory.Delete(dir, recursive: true);
    }

    [Fact]
    public void Provision_with_missing_policy_is_config_error()
    {
        Environment.SetEnvironmentVariable("TSB_POLICY",
            Path.Combine(Path.GetTempPath(), "tsb-no-such-policy.yaml"));
        Environment.SetEnvironmentVariable("TSB_VERIFIER", "http://192.0.2.10:8099");
        var dir = Path.Combine(Path.GetTempPath(), "tsb-policy2-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var contract = WriteContract(dir, "httpx-probe");
        var (code, _, err) = Support.Run("provision",
            "--contract", contract, "--run-id", "policy-less", "--jobdir", dir);
        Assert.Equal(2, code);
        Assert.Contains("policy missing", err);
        Environment.SetEnvironmentVariable("TSB_POLICY", null);
        Directory.Delete(dir, recursive: true);
    }

    private static string WriteContract(string dir, string moduleId) =>
        ContractsFor.Write(dir, moduleId);

    /// <summary>Contract writer for CLI-level tests (kept out of the way).</summary>
    internal static class ContractsFor
    {
        public static string Write(string dir, string moduleId)
        {
            var src = Path.Combine(AppContext.BaseDirectory, "fixtures", "contract-httpx.yaml");
            var dst = Path.Combine(dir, "contract.yaml");
            File.WriteAllText(dst, File.ReadAllText(src).Replace("id: httpx-probe", "id: " + moduleId, StringComparison.Ordinal));
            return dst;
        }
    }
}

public sealed class ProcTests
{
    [Fact]
    public void Zero_exit_is_success_and_captured()
    {
        var r = Proc.Try("true", Array.Empty<string>());
        Assert.NotNull(r);
        Assert.Equal(0, r!.Code);
    }

    [Fact]
    public void Nonzero_exit_is_try_null()
    {
        Assert.Null(Proc.Try("false", Array.Empty<string>()));
    }

    [Fact]
    public void Missing_binary_is_try_null_and_run_reports()
    {
        var o = new StringWriter();
        var r = Proc.Run("some-step", "/no/such/binary/tsb", Array.Empty<string>(), o);
        Assert.Null(r);
        Assert.Contains("broker: some-step failed:", o.ToString());
    }

    [Fact]
    public void First_stderr_line_is_reported_not_the_traceback()
    {
        // deterministic argv: no shell, the message carries one stderr line
        var o = new StringWriter();
        Proc.Run("echo-step", "sh", new[] { "-c", "echo boom >&2; exit 7" }, o);
        // (tests may use sh; the BROKER never does — argv stays split)
        Assert.Contains("broker: echo-step failed: boom", o.ToString());
    }
}

public sealed class GcAgeParseTests
{
    [Fact]
    public void Podman_created_format_parses_as_utc()
    {
        // podman prints "2026-12-17 12:26:11.423672009 +0000 UTC"; the 9-digit
        // fraction defeats DateTimeOffset.TryParse, which made gc overlook
        // EVERY lane (reported clean over live orphans) — pinned here.
        var dt = Podman.Created("2026-12-17 12:26:11.423672009 +0000 UTC");
        Assert.NotNull(dt);
        Assert.Equal(new DateTimeOffset(2026, 12, 17, 12, 26, 11, TimeSpan.Zero), dt);
        Assert.Null(Podman.Created("garbage"));
        Assert.Null(Podman.Created(""));
        Assert.Null(Podman.Created("2026-12-17T12:26:11Z"));
    }
}

public sealed class YamlSubsetTests
{
    [Fact]
    public void Flow_maps_and_comments_parse()
    {
        var y = Yaml.Parse(
            "# header comment\nid: m1\negress: { reqs: 5000, bytes: 200Mi }\nnested:\n  a: 1\n  b:\n    c: two\nlist:\n  - x\n  - y\n");
        var root = Assert.IsType<Dictionary<string, object?>>(y);
        Assert.Equal("m1", Yaml.Str(root, "id"));
        var egress = Assert.IsType<Dictionary<string, object?>>(root["egress"]);
        Assert.Equal("5000", Yaml.Str(egress, "reqs"));
        Assert.Equal("200Mi", Yaml.Str(egress, "bytes"));
        var nested = Assert.IsType<Dictionary<string, object?>>(root["nested"]);
        Assert.Equal("1", Yaml.Str(nested, "a"));
        var b = Assert.IsType<Dictionary<string, object?>>(nested["b"]);
        Assert.Equal("two", Yaml.Str(b, "c"));
        var list = Assert.IsType<List<object?>>(root["list"]);
        Assert.Equal(new[] { "x", "y" }, list.Cast<string>());
    }

    [Fact]
    public void Inline_hash_is_not_part_of_a_value()
    {
        var root = Assert.IsType<Dictionary<string, object?>>(Yaml.Parse("a: one # note\nb: two#notcomment\nc: 'quoted # hash'\n"));
        Assert.Equal("one", Yaml.Str(root, "a"));
        Assert.Equal("two#notcomment", Yaml.Str(root, "b"));
        Assert.Equal("quoted # hash", Yaml.Str(root, "c"));
    }
}

public sealed class BudgetAddonTests
{
    [PythonFact]
    public void Addon_self_test_passes_without_podman_or_mitm()
    {
        // the pure logic (parse/bucket/routing) is exercised INSIDE the addon
        // via --self-test; running it with -I keeps the interpreter clean.
        var (res, _) = Proc.TryRun(Support.Python!,
            new[] { "-I", Support.AddonPath, "--self-test" }, 30);
        Assert.True(res is not null && res.Code == 0,
            $"addon self-test exit={res?.Code}\nstdout:\n{res?.StdOut}\nstderr:\n{res?.StdErr}");
        Assert.Contains("self-test ok", res!.StdOut);
    }
}

/// <summary>
/// Discovery-time skip attributes (spec §Testing: `@skipif no podman`; it IS
/// present on this desk, so these run here and are excludable elsewhere).
/// </summary>
public sealed class PythonFactAttribute : FactAttribute
{
    public PythonFactAttribute()
    {
        if (Support.Python is null)
        {
            Skip = "no python3 on desk";
        }
    }
}

public sealed class PodmanFactAttribute : FactAttribute
{
    public PodmanFactAttribute()
    {
        if (!PodmanSupport.Available)
        {
            Skip = "no podman on desk";
        }
    }
}
