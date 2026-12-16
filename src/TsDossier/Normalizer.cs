using System.Globalization;

namespace TsDossier;

/// <summary>
/// Ingest-side normalization (dossier-ingest spec §Normalization). Subject must
/// normalize as a URL or a hostname (IDNA → ASCII, round-trip checked); only
/// `page_snapshot` subjects are exempt (page refs, not network subjects).
/// </summary>
public static class Normalizer
{
    private static readonly IdnMapping Idn = new() { UseStd3AsciiRules = true };

    /// <summary>Returns the normalized subject, or null when it is neither a URL nor a hostname.</summary>
    public static string? NormalizeSubject(string subject)
    {
        var s = subject.Trim();
        if (s.Length == 0)
        {
            return null;
        }

        if (TryUrl(s, out var url))
        {
            return url;
        }

        return TryHostname(s, out var host) ? host : null;
    }

    public static bool TryUrl(string s, out string normalized)
    {
        normalized = string.Empty;
        if (!Uri.TryCreate(s, UriKind.Absolute, out var uri) ||
            (uri.Scheme != "http" && uri.Scheme != "https"))
        {
            return false;
        }

        // IdnHost: lowercase, IDNA → ASCII (punycode).
        var host = uri.IdnHost;
        if (host.Length == 0)
        {
            return false;
        }

        var port = uri.Port;
        var isDefault = (uri.Scheme == "http" && port == 80) || (uri.Scheme == "https" && port == 443);
        var query = NormalizeQuery(uri.Query);

        normalized = uri.Scheme + "://" + host
                     + (isDefault ? string.Empty : ":" + port.ToString(CultureInfo.InvariantCulture))
                     + uri.AbsolutePath
                     + (query.Length == 0 ? string.Empty : "?" + query);
        return true;
    }

    public static bool TryHostname(string s, out string normalized)
    {
        normalized = string.Empty;
        var h = s.Trim().ToLowerInvariant();
        if (h.Length == 0 || h.Contains('/') || h.Contains(' ') || h.Contains('?') || h.Contains('#'))
        {
            return false;
        }

        if (h.EndsWith('.'))
        {
            h = h[..^1];
        }

        if (h.Length == 0)
        {
            return false;
        }

        string ascii;
        try
        {
            ascii = Idn.GetAscii(h);
        }
        catch (ArgumentException)
        {
            return false;
        }

        // IDNA round-trip: the ASCII form must decode back to what was given.
        try
        {
            if (!string.Equals(Idn.GetUnicode(ascii), h, StringComparison.Ordinal))
            {
                return false;
            }
        }
        catch (ArgumentException)
        {
            return false;
        }

        normalized = ascii;
        return true;
    }

    /// <summary>Sorts query params, drops tracking params, keeps the rest verbatim.</summary>
    public static string NormalizeQuery(string query)
    {
        if (string.IsNullOrEmpty(query) || query == "?")
        {
            return string.Empty;
        }

        var q = query.StartsWith('?') ? query[1..] : query;
        var kept = new List<(string Name, string Raw)>();
        foreach (var part in q.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = part.IndexOf('=');
            var name = eq < 0 ? part : part[..eq];
            var lower = name.ToLowerInvariant();
            if (lower.StartsWith("utm_") || lower is "fbclid" or "gclid" or "ysclid")
            {
                continue;
            }

            kept.Add((name, part));
        }

        kept.Sort(static (x, y) =>
        {
            var c = string.CompareOrdinal(x.Name, y.Name);
            return c != 0 ? c : string.CompareOrdinal(x.Raw, y.Raw);
        });
        return string.Join("&", kept.Select(static k => k.Raw));
    }
}
