using AssetRipper.Primitives;
using Cpp2IL.Core;
using Cpp2IL.Core.Model.Contexts;
using Cpp2IL.Core.Logging;

// Writes the names.tsv that apply_names.py feeds IDA, and the methods.tsv inlinecheck compares two
// builds with. Cpp2IL's address table holds one entry per method body, concrete generic
// instantiations included, which is what IDA has nothing of its own for. Several methods can share
// one body, and the first of them names it.
if (args.Length < 2)
{
    Console.Error.WriteLine("usage: idanames <GameAssembly.dll> <global-metadata.unpacked.dat> "
                            + "[-u 6000.5.7f1] [-o names.tsv] [-m methods.tsv]");
    return 2;
}

var binary = args[0];
var metadata = args[1];
var unity = "6000.5.7f1";
var outPath = "names.tsv";
string? methodsPath = null;
for (var i = 2; i < args.Length - 1; i++)
{
    if (args[i] == "-u") unity = args[++i];
    else if (args[i] == "-o") outPath = args[++i];
    else if (args[i] == "-m") methodsPath = args[++i];
}

Logger.VerboseLog += (m, s) => { };
Logger.InfoLog += (m, s) => Console.Write("  " + m);
Logger.WarningLog += (m, s) => Console.Write("  " + m);
Logger.ErrorLog += (m, s) => Console.Error.Write("  " + m);

Cpp2IlApi.Init();
Cpp2IlApi.InitializeLibCpp2Il(binary, metadata, UnityVersion.Parse(unity));
var ctx = Cpp2IlApi.CurrentAppContext!;

var rows = new List<(uint Rva, string Name)>();
var shared = 0;
foreach (var (_, methods) in ctx.MethodsByAddress)
{
    if (methods.Count == 0) continue;
    if (methods.Count > 1) shared += methods.Count - 1;

    // A generic definition and an instantiation of it can land on the same body. The instantiation
    // is the more useful name because it says which arguments reach this code.
    var method = methods.FirstOrDefault(m => m is ConcreteGenericMethodAnalysisContext) ?? methods[0];
    if (method.Rva == 0) continue;

    var type = TypeName(method.DeclaringType);
    var name = method.Name;
    if (method is ConcreteGenericMethodAnalysisContext concrete)
    {
        type = Spell(TypeName(concrete.BaseMethodContext.DeclaringType), concrete.TypeGenericParameters);
        name = Spell(concrete.BaseMethodContext.Name, concrete.MethodGenericParameters);
    }
    rows.Add(((uint)method.Rva, $"{type}$${name}"));
}

rows.Sort((a, b) => a.Rva.CompareTo(b.Rva));
using (var w = new StreamWriter(outPath))
    foreach (var (rva, name) in rows)
        w.Write($"{rva:x}\tm\t{name}\n");

Console.WriteLine($"{rows.Count} bodies named, {shared} further methods share one of them");
Console.WriteLine($"output  {outPath}");

if (methodsPath != null)
{
    // Every method rather than every body, because inlinecheck resolves a patch target by name and
    // then asks what shares its address. A method with no body of its own carries rva 0, which is
    // how shared generic code reads, and that is worth saying rather than leaving out.
    var written = 0;
    using var w = new StreamWriter(methodsPath);
    w.Write("rva\ttype\tmethod\tparams\tvirtual\n");
    foreach (var type in ctx.AllTypes)
        foreach (var method in type.Methods)
        {
            var parameters = string.Join(", ", method.Parameters.Select(p => p.ParameterType?.Name ?? "?"));
            var virt = (method.Attributes & System.Reflection.MethodAttributes.Virtual) != 0;
            w.Write($"{method.Rva:x}\t{TypeName(type)}\t{method.Name}\t{parameters}\t{(virt ? 1 : 0)}\n");
            written++;
        }
    Console.WriteLine($"{written} methods described");
    Console.WriteLine($"output  {methodsPath}");
}

return 0;

// Nested types read as Outer.Inner, with the namespace left off, which is how IDA already holds them.
static string TypeName(TypeAnalysisContext? type)
{
    if (type == null) return "Global";
    var name = type.Name;
    for (var outer = type.DeclaringType; outer != null; outer = outer.DeclaringType)
        name = outer.Name + "." + name;
    return name;
}

// A shared body is reached under one instantiation, so the arguments go in the name. The arity
// suffix il2cpp leaves on the definition name is dropped, the arguments say it instead.
static string Spell(string name, IReadOnlyList<TypeAnalysisContext> arguments)
{
    if (arguments.Count == 0) return name;
    var tick = name.LastIndexOf('`');
    if (tick > 0) name = name[..tick];
    return name + "<" + string.Join(", ", arguments.Select(a => a.Name)) + ">";
}
