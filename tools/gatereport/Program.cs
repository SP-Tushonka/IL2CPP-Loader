using System;
using System.IO;
using System.Linq;
using Iced.Intel;
using SPTushonka.PrePatch.Loader;

// gatereport <GameAssembly.dll> [name-filter] [--dump] | --at <rva> | --fielddefault
// Runs the prepatcher's decoders over a client build on disk and prints what the export
// restorer would do to each il2cpp export. --dump adds the wrapper disassembly, --at
// disassembles any function, --fielddefault runs the Class::GetDefaultFieldValue walk.
if (args.Length == 0)
{
    Console.Error.WriteLine("usage: gatereport <GameAssembly.dll> [name-filter] [--dump] | --at <rva> | --fielddefault");
    return 2;
}

var pe = new PeView(File.ReadAllBytes(args[0]));
if (args.Contains("--fielddefault"))
{
    int found = FieldDefaultFinder.Find(pe);
    pe.TryGetExport("il2cpp_field_static_get_value", out var staticGet);
    Console.WriteLine($"il2cpp_field_static_get_value @{staticGet.Rva:X} function start {pe.IsFunctionStart(staticGet.Rva)}");
    Console.WriteLine(found > 0 ? $"Class::GetDefaultFieldValue @{found:X} function start {pe.IsFunctionStart(found)}" : "Class::GetDefaultFieldValue not found");
    return 0;
}

int at = Array.IndexOf(args, "--at");
if (at >= 0 && at + 1 < args.Length)
{
    Disassemble(pe, Convert.ToInt32(args[at + 1], 16));
    return 0;
}

string filter = args.Skip(1).FirstOrDefault(a => !a.StartsWith("--", StringComparison.Ordinal));
bool dump = args.Contains("--dump");
int[] counts = new int[3];
int ungated = 0;
foreach (var export in pe.Exports.Where(e => e.Name.StartsWith("il2cpp_", StringComparison.Ordinal) && e.Rva > 0).OrderBy(e => e.Name))
{
    bool shown = filter == null || export.Name.Contains(filter, StringComparison.Ordinal);
    var plan = GateDecoder.Analyse(pe, export.Rva);
    if (plan == null)
    {
        ungated++;
        if (shown && dump)
        {
            Console.WriteLine($"{export.Name,-44} @{export.Rva:X} ungated");
            Disassemble(pe, export.Rva);
        }

        continue;
    }

    counts[(int)plan.Value.Kind]++;
    string what = plan.Value.Kind switch
    {
        GateFix.Accessor => "accessor    " + Hex(plan.Value.Stub),
        GateFix.PassThrough => "passthrough " + Hex(plan.Value.Stub),
        _ => $"in-place    {plan.Value.Writes.Count} writes: " + string.Join(" ", plan.Value.Writes.Select(w => $"{w.Rva:X}={Hex(w.Bytes)}")),
    };

    if (shown)
    {
        string via = plan.Value.Wrapper != export.Rva ? $"->{plan.Value.Wrapper:X}" : "";
        Console.WriteLine($"{export.Name,-44} @{export.Rva:X}{via} {what}");
        if (dump)
        {
            Disassemble(pe, plan.Value.Wrapper);
        }
    }
}

Console.WriteLine($"\n{counts[0]} accessors, {counts[1]} pass-through, {counts[2]} in-place, {ungated} ungated");
return 0;

static string Hex(byte[] bytes) => string.Join("", bytes.Select(b => b.ToString("X2")));

static void Disassemble(PeView pe, int rva)
{
    var formatter = new NasmFormatter();
    var output = new StringOutput();
    foreach (var insn in X64.Function(pe.ReadRva(rva, 0x400), rva))
    {
        formatter.Format(insn, output);
        Console.WriteLine($"    {insn.IP:X}: {output.ToStringAndReset()}");
    }

    Console.WriteLine();
}
