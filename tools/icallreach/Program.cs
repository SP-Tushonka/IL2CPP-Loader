using Mono.Cecil;
using Mono.Cecil.Cil;

// Lists the engine icalls a mod can reach that the loader cannot answer.
//
// usage: icallreach [--by-name] <interop dir> <icalls.tsv> <mod dll>...
//
// icalls.tsv comes from `icallnames.py solve`. --by-name is for a mod built against the Mono game,
// whose Unity references are matched to the interop methods of the same name.

var byName = args.Contains("--by-name");
var rest = args.Where(a => a != "--by-name").ToArray();
if (rest.Length < 3)
{
    Console.Error.WriteLine("usage: icallreach [--by-name] <interop dir> <icalls.tsv> <mod dll>...");
    return 1;
}

var interopDir = rest[0];
var answered = new HashSet<string>(File.ReadLines(rest[1]).Select(line => line.Split('\t')[0]));
var resolver = new DefaultAssemblyResolver();
resolver.AddSearchDirectory(interopDir);
resolver.AddSearchDirectory(Path.Combine(Path.GetDirectoryName(Path.GetFullPath(interopDir))!, "core"));
var parameters = new ReaderParameters { AssemblyResolver = resolver };
var interopNames = new HashSet<string>(Directory.GetFiles(interopDir, "*.dll").Select(Path.GetFileNameWithoutExtension));

var icallOfField = new Dictionary<FieldDefinition, string>();
var indexed = new HashSet<TypeDefinition>();
var visited = new HashSet<MethodDefinition>();
var reached = new SortedDictionary<string, SortedSet<string>>();

// Il2CppInterop resolves a class's icalls in its static constructor, a name and then the field that keeps the delegate
void Index(TypeDefinition type)
{
    if (!indexed.Add(type))
    {
        return;
    }

    var constructor = type.Methods.FirstOrDefault(m => m.Name == ".cctor" && m.HasBody);
    if (constructor == null)
    {
        return;
    }

    string pending = null;
    foreach (var instruction in constructor.Body.Instructions)
    {
        if (instruction.OpCode == OpCodes.Ldstr)
        {
            pending = (string)instruction.Operand;
        }
        else if (instruction.OpCode == OpCodes.Stsfld && pending != null && instruction.Operand is FieldReference field && field.Name.EndsWith("DelegateField"))
        {
            var definition = field.Resolve();
            if (definition != null)
            {
                icallOfField[definition] = pending;
            }

            pending = null;
        }
    }
}

void Walk(MethodDefinition method, string origin, int depth)
{
    if (depth > 12 || !method.HasBody || !visited.Add(method))
    {
        return;
    }

    Index(method.DeclaringType);
    // A method the game compiled binds its icalls through the game's own wrappers
    if (method.Body.Instructions.Any(i => i.Operand is FieldReference f && f.Name.StartsWith("NativeMethodInfoPtr")))
    {
        return;
    }

    foreach (var instruction in method.Body.Instructions)
    {
        if (instruction.OpCode == OpCodes.Ldsfld && instruction.Operand is FieldReference field && field.Name.EndsWith("DelegateField"))
        {
            var definition = field.Resolve();
            if (definition != null)
            {
                Index(definition.DeclaringType);
                if (icallOfField.TryGetValue(definition, out var icall) && !answered.Contains(icall))
                {
                    if (!reached.TryGetValue(icall, out var origins))
                    {
                        reached[icall] = origins = [];
                    }

                    origins.Add(origin);
                }
            }
        }

        if (instruction.Operand is MethodReference call && interopNames.Contains(call.DeclaringType.Scope.Name.Replace(".dll", "")))
        {
            MethodDefinition target = null;
            try
            {
                target = call.Resolve();
            }
            catch (AssemblyResolutionException)
            {
            }

            if (target != null)
            {
                Walk(target, origin, depth + 1);
            }
        }
    }
}

var interopTypes = new Dictionary<string, TypeDefinition>();
if (byName)
{
    foreach (var file in Directory.GetFiles(interopDir, "Unity*.dll"))
    {
        foreach (var type in AssemblyDefinition.ReadAssembly(file, parameters).MainModule.GetTypes())
        {
            interopTypes.TryAdd(type.FullName, type);
        }
    }
}

foreach (var path in rest.Skip(2))
{
    var assembly = AssemblyDefinition.ReadAssembly(path, parameters);
    foreach (var type in assembly.MainModule.GetTypes())
    foreach (var method in type.Methods.Where(m => m.HasBody))
    foreach (var instruction in method.Body.Instructions)
    {
        if (instruction.Operand is not MethodReference call)
        {
            continue;
        }

        var origin = $"{assembly.Name.Name}: {type.Name}.{method.Name} -> {call.DeclaringType.Name}.{call.Name}";
        var targets = new List<MethodDefinition>();
        if (byName)
        {
            if (interopTypes.TryGetValue(call.DeclaringType.GetElementType().FullName, out var interopType))
            {
                targets.AddRange(interopType.Methods.Where(m => m.Name == call.Name && m.Parameters.Count == call.Parameters.Count));
            }
        }
        else if (interopNames.Contains(call.DeclaringType.Scope.Name.Replace(".dll", "")))
        {
            try
            {
                var target = call.Resolve();
                if (target != null)
                {
                    targets.Add(target);
                }
            }
            catch (AssemblyResolutionException)
            {
            }
        }

        foreach (var target in targets)
        {
            visited.Clear();
            Walk(target, origin, 0);
        }
    }
}

foreach (var (icall, origins) in reached)
{
    Console.WriteLine($"{icall}\t{origins.Count} call sites\t{origins.First()}");
}

Console.Error.WriteLine($"{reached.Count} icalls reached that the loader cannot answer");
return 0;
