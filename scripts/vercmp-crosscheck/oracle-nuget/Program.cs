// SPDX-License-Identifier: AGPL-3.0-or-later

// The NuGet oracle for scripts/vercmp-crosscheck: NuGetVersion.TryParse and VersionComparer.Default
// from NuGet.Versioning, as the NuGet client in the dotnet SDK uses them.
//
// It reads one JSON request on stdin and writes one JSON answer on stdout, like oracle.js.
//
//   {"op": "valid", "versions": [s...]}    -> {"valid": [bool...]}
//   {"op": "order", "versions": [s...]}    -> {"ranks": [int...]}   s must be valid
//   {"op": "probe", "templates": [t...]}   -> {"probe": [[code point...]...]}
//   {"op": "lower", "names": [s...]}       -> {"names": [s...]}     string.ToLowerInvariant
//
// probe returns, for each template, every code point c outside the surrogates for which
// t.Replace("{}", c) is a valid version.
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.Json;
using NuGet.Versioning;

using var stdin = Console.OpenStandardInput();
var req = JsonDocument.Parse(stdin).RootElement;
var res = new Dictionary<string, object>();
switch (req.GetProperty("op").GetString())
{
    case "valid":
        res["valid"] = Strings(req, "versions").Select(s => NuGetVersion.TryParse(s, out _)).ToList();
        break;
    case "order":
        res["ranks"] = Ranks(Strings(req, "versions"));
        break;
    case "probe":
        res["probe"] = Strings(req, "templates").Select(Probe).ToList();
        break;
    case "lower":
        res["names"] = Strings(req, "names").Select(s => s.ToLowerInvariant()).ToList();
        break;
    default:
        throw new ArgumentException("unknown op");
}
res["nuget_versioning"] = typeof(NuGetVersion).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion;
res["dotnet"] = RuntimeInformation.FrameworkDescription;
using var stdout = Console.OpenStandardOutput();
JsonSerializer.Serialize(stdout, res);

static List<string> Strings(JsonElement req, string name) =>
    req.GetProperty(name).EnumerateArray().Select(e => e.GetString()!).ToList();

// Ranks gives equal versions one rank and orders ranks by VersionComparer.Default.
static int[] Ranks(List<string> versions)
{
    var parsed = versions.Select(s => NuGetVersion.TryParse(s, out var v) ? v : throw new ArgumentException($"not valid: {s}")).ToList();
    var order = Enumerable.Range(0, parsed.Count).OrderBy(i => parsed[i], VersionComparer.Default).ToList();
    var ranks = new int[parsed.Count];
    var rank = 0;
    for (var k = 0; k < order.Count; k++)
    {
        if (k > 0 && VersionComparer.Default.Compare(parsed[order[k - 1]], parsed[order[k]]) != 0)
        {
            rank++;
        }
        ranks[order[k]] = rank;
    }
    return ranks;
}

static List<int> Probe(string template)
{
    var accepted = new List<int>();
    for (var c = 0; c <= 0x10FFFF; c++)
    {
        if (c >= 0xD800 && c <= 0xDFFF)
        {
            continue;
        }
        if (NuGetVersion.TryParse(template.Replace("{}", char.ConvertFromUtf32(c)), out _))
        {
            accepted.Add(c);
        }
    }
    return accepted;
}
