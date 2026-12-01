// Dumps the signature of every engine icall and the layout of every engine type from Unity's managed
// assemblies. Usage: dotnet run sigdump.cs <Variations/il2cpp/Managed> <signatures.json>
#:property PublishAot=false
#:property JsonSerializerIsReflectionEnabledByDefault=true
using System.Collections.Immutable;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Text.Json;

var icalls = new List<object>();
var types = new Dictionary<string, object>();
foreach (var path in Directory.GetFiles(args[0], "*.dll"))
{
    using var pe = new PEReader(File.OpenRead(path));
    if (!pe.HasMetadata)
        continue;
    var reader = pe.GetMetadataReader();
    var names = new Names(reader);
    foreach (var handle in reader.TypeDefinitions)
    {
        var type = reader.GetTypeDefinition(handle);
        var typeName = names.Of(handle);
        var fields = new List<object>();
        foreach (var fieldHandle in type.GetFields())
        {
            var field = reader.GetFieldDefinition(fieldHandle);
            if ((field.Attributes & FieldAttributes.Static) != 0)
                continue;
            fields.Add(new { name = reader.GetString(field.Name), type = field.DecodeSignature(names, null), offset = field.GetOffset() });
        }

        types[typeName] = new
        {
            parent = type.BaseType.IsNil ? null : names.Of(type.BaseType),
            size = type.GetLayout().Size,
            constructible = type.GetMethods().Any(m => IsDefaultConstructor(reader, m)),
            @abstract = (type.Attributes & TypeAttributes.Abstract) != 0,
            fields,
        };

        foreach (var methodHandle in type.GetMethods())
        {
            var method = reader.GetMethodDefinition(methodHandle);
            if ((method.ImplAttributes & MethodImplAttributes.InternalCall) == 0)
                continue;
            var signature = method.DecodeSignature(names, null);
            var methodName = reader.GetString(method.Name);
            // The method an _Injected icall was generated for still has the types the icall flattens to pointers
            object? wrapper = null;
            if (methodName.EndsWith("_Injected"))
            {
                var wrappers = type.GetMethods().Select(reader.GetMethodDefinition)
                    .Where(m => reader.GetString(m.Name) == methodName[..^9]).ToList();
                if (wrappers.Count == 1)
                {
                    var wrapped = wrappers[0].DecodeSignature(names, null);
                    wrapper = new
                    {
                        @static = (wrappers[0].Attributes & MethodAttributes.Static) != 0,
                        returns = wrapped.ReturnType,
                        takes = wrapped.ParameterTypes,
                    };
                }
            }

            // Which reference parameters the icall only writes to
            var outs = new bool[signature.ParameterTypes.Length];
            foreach (var parameterHandle in method.GetParameters())
            {
                var parameter = reader.GetParameter(parameterHandle);
                if (parameter.SequenceNumber >= 1 && parameter.SequenceNumber <= outs.Length)
                    outs[parameter.SequenceNumber - 1] = (parameter.Attributes & ParameterAttributes.Out) != 0;
            }

            icalls.Add(new
            {
                name = typeName + "::" + methodName,
                @static = (method.Attributes & MethodAttributes.Static) != 0,
                returns = signature.ReturnType,
                takes = signature.ParameterTypes,
                outs,
                wrapper,
            });
        }
    }
}

File.WriteAllText(args[1], JsonSerializer.Serialize(new { icalls, types }));
Console.WriteLine($"{icalls.Count} icalls and {types.Count} types written to {args[1]}");

static bool IsDefaultConstructor(MetadataReader reader, MethodDefinitionHandle handle)
{
    var method = reader.GetMethodDefinition(handle);
    return reader.GetString(method.Name) == ".ctor" && (method.Attributes & MethodAttributes.Public) != 0 &&
           method.GetParameters().Count == 0;
}

internal sealed class Names(MetadataReader reader) : ISignatureTypeProvider<string, object?>
{
    public string Of(EntityHandle handle)
    {
        return handle.Kind switch
        {
            HandleKind.TypeDefinition => GetTypeFromDefinition(reader, (TypeDefinitionHandle)handle, 0),
            HandleKind.TypeReference => GetTypeFromReference(reader, (TypeReferenceHandle)handle, 0),
            _ => GetTypeFromSpecification(reader, null, (TypeSpecificationHandle)handle, 0),
        };
    }

    public string GetTypeFromDefinition(MetadataReader r, TypeDefinitionHandle handle, byte rawTypeKind)
    {
        var type = r.GetTypeDefinition(handle);
        var name = r.GetString(type.Name);
        var outer = type.GetDeclaringType();
        if (!outer.IsNil)
            return GetTypeFromDefinition(r, outer, 0) + "/" + name;
        var scope = r.GetString(type.Namespace);
        return scope.Length == 0 ? name : scope + "." + name;
    }

    public string GetTypeFromReference(MetadataReader r, TypeReferenceHandle handle, byte rawTypeKind)
    {
        var type = r.GetTypeReference(handle);
        var name = r.GetString(type.Name);
        if (type.ResolutionScope.Kind == HandleKind.TypeReference)
            return GetTypeFromReference(r, (TypeReferenceHandle)type.ResolutionScope, 0) + "/" + name;
        var scope = r.GetString(type.Namespace);
        return scope.Length == 0 ? name : scope + "." + name;
    }

    public string GetTypeFromSpecification(MetadataReader r, object? context, TypeSpecificationHandle handle, byte rawTypeKind)
    {
        return r.GetTypeSpecification(handle).DecodeSignature(this, context);
    }

    public string GetPrimitiveType(PrimitiveTypeCode code)
    {
        return "System." + code;
    }

    public string GetSZArrayType(string element) => element + "[]";
    public string GetArrayType(string element, ArrayShape shape) => element + "[,]";
    public string GetByReferenceType(string element) => element + "&";
    public string GetPointerType(string element) => element + "*";
    public string GetPinnedType(string element) => element;
    public string GetModifiedType(string modifier, string unmodified, bool isRequired) => unmodified;
    public string GetGenericInstantiation(string generic, ImmutableArray<string> arguments) => generic + "<" + string.Join(",", arguments) + ">";
    public string GetGenericMethodParameter(object? context, int index) => "!!" + index;
    public string GetGenericTypeParameter(object? context, int index) => "!" + index;
    public string GetFunctionPointerType(MethodSignature<string> signature) => "fnptr";
}
