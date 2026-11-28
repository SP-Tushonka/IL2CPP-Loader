using System.Buffers.Binary;
using System.Globalization;
using System.Text.RegularExpressions;

// inlinecheck --old <GameAssembly.dll> <methods.tsv> --new <GameAssembly.dll> <methods.tsv> <source-dir>... [--all]
// Finds every method the sources hook through AccessTools or GetMethod and compares its direct call sites
// between two client builds. A detour on a method the compiler inlined into its callers installs but never runs.
// The method tables come from `idanames -m`.
if (args.Length < 7 || args[0] != "--old" || args[3] != "--new")
{
    Console.Error.WriteLine("usage: inlinecheck --old <GameAssembly.dll> <methods.tsv> --new <GameAssembly.dll> <methods.tsv> <source-dir>... [--all]");
    return 2;
}

bool all = args.Contains("--all");
var sources = args.Skip(6).Where(a => a != "--all").ToArray();
var targets = SourceTargets.Find(sources);
var oldBuild = new Build(args[1], args[2]);
var newBuild = new Build(args[4], args[5]);

var oldRvas = targets.Keys.SelectMany(oldBuild.Dump.Lookup).Select(m => m.Rva);
var newRvas = targets.Keys.SelectMany(newBuild.Dump.Lookup).Select(m => m.Rva);
var oldCalls = oldBuild.Image.ScanCalls(oldRvas.ToHashSet());
var newCalls = newBuild.Image.ScanCalls(newRvas.ToHashSet());

int lost = 0, gone = 0, folded = 0, unresolved = 0, ok = 0;
foreach (var (key, files) in targets.OrderBy(t => t.Key.Type).ThenBy(t => t.Key.Name))
{
    string where = files.Min();
    var before = oldBuild.Dump.Lookup(key);
    var after = newBuild.Dump.Lookup(key);
    if (after.Count == 0)
    {
        if (before.Count > 0)
        {
            gone++;
            Console.WriteLine($"GONE       {key.Type}.{key.Name}  in the old build, missing from the new build  {where}");
        }
        else
        {
            unresolved++;
            if (all)
            {
                Console.WriteLine($"UNRESOLVED {key.Type}.{key.Name}  {newBuild.Dump.Why(key)}  {where}");
            }
        }

        continue;
    }

    foreach (var method in after)
    {
        var match = before.FirstOrDefault(m => m.Params == method.Params) ?? (before.Count == 1 && after.Count == 1 ? before[0] : null);
        int was = match == null ? -1 : oldCalls.Count(match.Rva);
        int now = newCalls.Count(method.Rva);
        string signature = $"{method.Class}.{method.Name}({Short(method.Params)})";
        if (was > 0 && now == 0)
        {
            lost++;
            var inside = oldCalls.Sites(match.Rva).Select(site => oldBuild.FunctionName(site)).Distinct();
            Console.WriteLine($"LOST       {signature}  calls {was} -> 0, now inside: {string.Join(", ", inside)}  {where}");
            continue;
        }

        int sharers = newBuild.Dump.SharingRva(method.Rva);
        if (sharers > 1)
        {
            folded++;
            Console.WriteLine($"FOLDED     {signature}  body shared by {sharers} methods  {where}");
            continue;
        }

        ok++;
        if (all)
        {
            string kind = now == 0 ? (method.Virtual ? "  virtual or callback" : "  callback") : "";
            Console.WriteLine($"ok         {signature}  calls {(was < 0 ? "?" : was)} -> {now}{kind}  {where}");
        }
    }
}

Console.WriteLine($"\n{targets.Count} targets: {lost} lost, {gone} gone, {folded} folded, {ok} ok, {unresolved} unresolved");
return lost + gone > 0 ? 1 : 0;

static string Short(string text) => text.Length > 60 ? text[..57] + "..." : text;

record MethodKey(string Type, string Name);

record DumpMethod(string Class, string Name, int Rva, string Params, bool Virtual);

/// <summary>
///     Methods of an idanames methods.tsv keyed by simple class name and method name
/// </summary>
sealed class Dump
{
    private readonly Dictionary<MethodKey, List<DumpMethod>> _methods = [];
    private readonly HashSet<MethodKey> _generic = [];
    private readonly Dictionary<int, List<DumpMethod>> _byRva = [];

    public Dump(string path)
    {
        bool header = true;
        foreach (var line in File.ReadLines(path))
        {
            if (header)
            {
                header = false;
                if (line.StartsWith("rva\t", StringComparison.Ordinal)) continue;
            }

            var cell = line.Split('\t');
            if (cell.Length < 5 || !int.TryParse(cell[0], NumberStyles.HexNumber, null, out int rva))
            {
                continue;
            }

            string cls = cell[1];
            string name = Names.Method(cell[2]);
            var key = new MethodKey(Names.Type(cls), name);

            // Shared generic code carries no body of its own, so there is no address to count callers at.
            if (rva == 0)
            {
                _generic.Add(key);
                continue;
            }

            var method = new DumpMethod(cls, name, rva, cell[3], cell[4] == "1");
            Add(_methods, key, method);
            Add(_byRva, rva, method);
        }
    }

    public List<DumpMethod> Lookup(MethodKey key) => _methods.TryGetValue(key, out var list) ? list : [];

    public int SharingRva(int rva) => _byRva.TryGetValue(rva, out var list) ? list.Count : 0;

    public string NameAt(int rva) => _byRva.TryGetValue(rva, out var list) ? $"{list[0].Class}.{list[0].Name}" + (list.Count > 1 ? $" (+{list.Count - 1})" : "") : null;

    public string Why(MethodKey key) => _generic.Contains(key) ? "generic class, shared code has no rva" : "not in the method table";

    private static void Add<TKey>(Dictionary<TKey, List<DumpMethod>> map, TKey key, DumpMethod method)
    {
        if (!map.TryGetValue(key, out var list))
        {
            map[key] = list = [];
        }

        list.Add(method);
    }
}

/// <summary>
///     Name normalisation shared by the dump and the sources. Interop turns &lt;X&gt;d__4 into _X_d__4
/// </summary>
static class Names
{
    public static string Type(string text)
    {
        string last = LastSegment(text);
        if (!last.StartsWith('<'))
        {
            int generic = last.IndexOfAny(['<', '`', ',']);
            if (generic > 0)
            {
                last = last[..generic];
            }
        }

        return last.Replace('<', '_').Replace('>', '_');
    }

    public static string Method(string text)
    {
        if (text.EndsWith(".ctor", StringComparison.Ordinal))
        {
            return text.EndsWith(".cctor", StringComparison.Ordinal) ? ".cctor" : ".ctor";
        }

        return LastSegment(text).Replace('<', '_').Replace('>', '_');
    }

    private static string LastSegment(string text)
    {
        int depth = 0;
        int start = 0;
        for (int i = 0; i < text.Length; i++)
        {
            if (text[i] == '<')
            {
                depth++;
            }
            else if (text[i] == '>')
            {
                depth--;
            }
            else if (text[i] == '.' && depth == 0)
            {
                start = i + 1;
            }
        }

        return text[start..].Trim();
    }
}

/// <summary>
///     Methods named in AccessTools and GetMethod calls across C# sources, with the files naming them
/// </summary>
static class SourceTargets
{
    private static readonly Regex Alias = new(@"^\s*using\s+(\w+)\s*=\s*([\w\.]+(?:<[^;]*>)?)\s*;", RegexOptions.Multiline | RegexOptions.Compiled);
    private const string Member = @"(?:nameof\((?<nameof>[^()]+)\)|""(?<literal>[^""]+)"")";

    private static readonly Regex Reflect = new(
        @"AccessTools\s*\.\s*(?<kind>Method|DeclaredMethod|PropertyGetter|PropertySetter|DeclaredPropertyGetter|DeclaredPropertySetter|Constructor|DeclaredConstructor)\(\s*typeof\((?<type>[^()]+)\)\s*(?:,\s*" + Member + ")?"
            + @"|AccessTools\s*\.\s*(?<kind>Method)\(\s*""(?<type>[\w\.]+):(?<literal>\w+)"""
            + @"|typeof\((?<type>[^()]+)\)\s*\.\s*(?<kind>GetMethod)\(\s*" + Member
            + @"|typeof\((?<type>[^()]+)\)\s*\.\s*(?<kind>GetConstructor)\("
            + @"|typeof\((?<type>[^()]+)\)\s*\.\s*GetProperty\(\s*" + Member + @"[^;]*?\.\s*(?<kind>GetGetMethod|GetSetMethod)\("
            + @"|typeof\((?<type>[^()]+)\)\s*\.\s*GetMethods\([^;]*?\.Name\s*==\s*" + Member
            + @"|ByNativeName\(\s*typeof\((?<type>[^()]+)\)\s*,\s*""(?<literal>[^""]+)""",
        RegexOptions.Compiled);

    private static readonly string[] Skipped = ["obj", "bin", ".git"];

    public static Dictionary<MethodKey, SortedSet<string>> Find(IEnumerable<string> roots)
    {
        var found = new Dictionary<MethodKey, SortedSet<string>>();
        foreach (var root in roots)
        {
            foreach (var file in Files(root))
            {
                string text = File.ReadAllText(file);
                var aliases = Alias.Matches(text).GroupBy(a => a.Groups[1].Value).ToDictionary(g => g.Key, g => g.First().Groups[2].Value);
                foreach (Match m in Reflect.Matches(text))
                {
                    string type = m.Groups["type"].Value.Trim();
                    if (aliases.TryGetValue(type, out var aliased))
                    {
                        type = aliased;
                    }

                    string member = m.Groups["nameof"].Success ? m.Groups["nameof"].Value : m.Groups["literal"].Value;
                    string kind = m.Groups["kind"].Value;
                    if (kind.EndsWith("Constructor", StringComparison.Ordinal))
                    {
                        member = ".ctor";
                    }
                    else if (member.Length == 0)
                    {
                        continue;
                    }
                    else
                    {
                        member = Names.Method(member);
                        if (kind.EndsWith("PropertyGetter", StringComparison.Ordinal) || kind == "GetGetMethod")
                        {
                            member = "get_" + member;
                        }
                        else if (kind.EndsWith("PropertySetter", StringComparison.Ordinal) || kind == "GetSetMethod")
                        {
                            member = "set_" + member;
                        }
                    }

                    var key = new MethodKey(Names.Type(type), member);
                    if (!found.TryGetValue(key, out var files))
                    {
                        found[key] = files = [];
                    }

                    files.Add(Path.GetRelativePath(Path.GetDirectoryName(Path.GetFullPath(root)), file));
                }
            }
        }

        return found;
    }

    private static IEnumerable<string> Files(string dir)
    {
        foreach (var file in Directory.EnumerateFiles(dir, "*.cs"))
        {
            yield return file;
        }

        foreach (var sub in Directory.EnumerateDirectories(dir))
        {
            if (Skipped.Contains(Path.GetFileName(sub), StringComparer.OrdinalIgnoreCase))
            {
                continue;
            }

            foreach (var file in Files(sub))
            {
                yield return file;
            }
        }
    }
}

/// <summary>
///     A client build, its image and its dump
/// </summary>
sealed class Build(string dll, string dump)
{
    public Image Image { get; } = new(File.ReadAllBytes(dll));

    public Dump Dump { get; } = new(dump);

    public string FunctionName(int site)
    {
        int start = Image.FunctionStart(site);
        return start < 0 ? $"?@{site:X}" : Dump.NameAt(start) ?? $"sub_{start:X}";
    }
}

/// <summary>
///     Direct rel32 call and jmp sites into a set of target rvas
/// </summary>
sealed class CallSites(Dictionary<int, List<int>> sites)
{
    public int Count(int rva) => sites.TryGetValue(rva, out var list) ? list.Count : 0;

    public IEnumerable<int> Sites(int rva) => sites.TryGetValue(rva, out var list) ? list : [];
}

/// <summary>
///     PE64 view with the executable sections and the exception directory
/// </summary>
sealed class Image
{
    private const uint Execute = 0x20000000;

    private readonly byte[] _data;
    private readonly List<(int Va, int Size, int Raw)> _sections = [];
    private readonly List<(int Va, int Size, int Raw)> _code = [];
    private readonly int[] _begins;
    private readonly int[] _unwind;

    public Image(byte[] data)
    {
        _data = data;
        int pe = I32(0x3C);
        int count = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(pe + 6));
        int optional = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(pe + 20));
        int table = pe + 24 + optional;
        for (int i = 0; i < count; i++)
        {
            int s = table + 40 * i;
            var section = (I32(s + 12), I32(s + 16), I32(s + 20));
            _sections.Add(section);
            if ((BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(s + 36)) & Execute) != 0)
            {
                _code.Add(section);
            }
        }

        // Data directory 3 is the exception table, 24 bytes per entry after the PE32+ optional header fields
        int directory = pe + 24 + 112 + 3 * 8;
        int pdata = Offset(I32(directory));
        int entries = I32(directory + 4) / 12;
        _begins = new int[entries];
        _unwind = new int[entries];
        for (int i = 0; i < entries; i++)
        {
            _begins[i] = I32(pdata + 12 * i);
            _unwind[i] = I32(pdata + 12 * i + 8);
        }
    }

    public CallSites ScanCalls(HashSet<int> targets)
    {
        var sites = new Dictionary<int, List<int>>();
        foreach (var (va, size, raw) in _code)
        {
            var code = _data.AsSpan(raw, Math.Min(size, _data.Length - raw));
            for (int i = 0; i + 5 <= code.Length; i++)
            {
                byte op = code[i];
                if (op != 0xE8 && op != 0xE9)
                {
                    continue;
                }

                int target = va + i + 5 + BinaryPrimitives.ReadInt32LittleEndian(code[(i + 1)..]);
                if (targets.Contains(target))
                {
                    if (!sites.TryGetValue(target, out var list))
                    {
                        sites[target] = list = [];
                    }

                    list.Add(va + i);
                }
            }
        }

        return new CallSites(sites);
    }

    /// <summary>
    ///     Start of the function holding an rva, following chained unwind info back to the primary entry
    /// </summary>
    public int FunctionStart(int rva)
    {
        int i = Array.BinarySearch(_begins, rva);
        if (i < 0)
        {
            i = ~i - 1;
        }

        if (i < 0)
        {
            return -1;
        }

        int begin = _begins[i];
        int unwind = _unwind[i];
        for (int guard = 0; guard < 32; guard++)
        {
            int info = Offset(unwind & ~1);
            if (info < 0 || (_data[info] >> 3 & 0x4) == 0)
            {
                break;
            }

            int codes = _data[info + 2];
            int chained = info + 4 + ((codes + 1) & ~1) * 2;
            begin = I32(chained);
            unwind = I32(chained + 8);
        }

        return begin;
    }

    private int Offset(int rva)
    {
        foreach (var (va, size, raw) in _sections)
        {
            if (rva >= va && rva < va + size)
            {
                return rva - va + raw;
            }
        }

        return -1;
    }

    private int I32(int offset) => BinaryPrimitives.ReadInt32LittleEndian(_data.AsSpan(offset));
}
