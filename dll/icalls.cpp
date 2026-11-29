#include "runtime.h"
#include "build_profile.h"
#include "icall_solved.h"
#include "../src/export_lookup.h"
#include "../src/pe.h"
#include <cstring>
#include <string>
#include <string_view>

// The player registers engine icalls under random names. Each method's compiled wrapper passes its
// random name to the resolver, so a lookup by the real name is answered by reading that wrapper.
namespace loader::bridge {
namespace {

struct Il2Cpp {
	void* (*resolve_icall)(const char*);
	void (*add_internal_call)(const char*, const void*);
	void* (*domain_get)();
	void** (*domain_get_assemblies)(void*, size_t*);
	void* (*assembly_get_image)(void*);
	void* (*class_from_name)(void*, const char*, const char*);
	void* (*class_get_nested_types)(void*, void**);
	const char* (*class_get_name)(void*);
	void* (*class_get_methods)(void*, void**);
	const char* (*method_get_name)(void*);
	uint32_t (*method_get_flags)(void*, uint32_t*);
};

Il2Cpp il2cpp{};
uintptr_t resolver = 0;
uintptr_t image_start = 0;
uintptr_t image_end = 0;
bool aliases_match_player = false;
bool solved_match_player = false;

constexpr uint32_t kInternalCall = 0x1000;

template <class T> bool bind(FARPROC* table, const char* name, T& slot) {
	const size_t index = exports::find(name);
	slot = index == exports::kCount ? nullptr : reinterpret_cast<T>(table[index]);
	return slot != nullptr;
}

const char* wrapper_name(uintptr_t code) {
	if (code < image_start || code >= image_end)
		return nullptr;
	DWORD64 base = 0;
	const RUNTIME_FUNCTION* entry = RtlLookupFunctionEntry(code, &base, nullptr);
	if (!entry)
		return nullptr;

	const char* found = nullptr;
	const auto* end = reinterpret_cast<const uint8_t*>(base + entry->EndAddress);
	for (auto* at = reinterpret_cast<const uint8_t*>(base + entry->BeginAddress); at + 12 <= end; ++at) {
		// The wrapper loads its icall's name into rcx and calls the resolver straight after
		if (at[0] != 0x48 || at[1] != 0x8D || at[2] != 0x0D || at[7] != 0xE8)
			continue;
		if (reinterpret_cast<uintptr_t>(at) + 12 + int32_t(pe::rd32(at, 8)) != resolver)
			continue;
		const auto* name = reinterpret_cast<const char*>(at + 7 + int32_t(pe::rd32(at, 3)));
		if (found && strcmp(found, name) != 0)
			return nullptr;
		found = name;
	}
	return found;
}

void* nested_type(void* klass, std::string_view name) {
	void* iter = nullptr;
	while (void* inner = il2cpp.class_get_nested_types(klass, &iter))
		if (name == il2cpp.class_get_name(inner))
			return inner;
	return nullptr;
}

// Nested types are spelled Outer/Inner, and only the outermost one carries the namespace
void* find_class(std::string_view type) {
	const size_t slash = type.find('/');
	const std::string_view outer = type.substr(0, slash);
	const size_t dot = outer.rfind('.');
	const std::string space(dot == std::string_view::npos ? std::string_view{} : outer.substr(0, dot));
	const std::string name(dot == std::string_view::npos ? outer : outer.substr(dot + 1));

	void* domain = il2cpp.domain_get();
	size_t count = 0;
	void** assemblies = domain ? il2cpp.domain_get_assemblies(domain, &count) : nullptr;
	for (size_t i = 0; i < count; ++i) {
		void* image = il2cpp.assembly_get_image(assemblies[i]);
		void* klass = il2cpp.class_from_name(image, space.c_str(), name.c_str());
		if (!klass)
			continue;
		for (size_t at = slash; klass && at != std::string_view::npos;) {
			const size_t next = type.find('/', at + 1);
			klass = nested_type(klass, type.substr(at + 1, next - at - 1));
			at = next;
		}
		return klass;
	}
	return nullptr;
}

// Overloads that disagree, or one without a compiled body, leave the name unanswered. Answering
// could hand the caller a function with a different signature.
const char* registered_name(const char* icall) {
	const char* separator = icall ? strstr(icall, "::") : nullptr;
	if (!separator)
		return nullptr;
	void* klass = find_class(std::string_view(icall, separator - icall));
	if (!klass)
		return nullptr;
	// Callers may pass the signature in brackets after the method name
	const std::string_view method(separator + 2, strcspn(separator + 2, "("));

	const char* found = nullptr;
	void* iter = nullptr;
	while (void* candidate = il2cpp.class_get_methods(klass, &iter)) {
		if (method != il2cpp.method_get_name(candidate))
			continue;
		uint32_t implementation = 0;
		il2cpp.method_get_flags(candidate, &implementation);
		if (!(implementation & kInternalCall))
			continue;
		// A MethodInfo starts with the address of the method's compiled body
		const char* name = wrapper_name(*static_cast<const uintptr_t*>(candidate));
		if (!name || (found && strcmp(found, name) != 0))
			return nullptr;
		found = name;
	}
	return found;
}

const char* aliased_name(const char* icall) {
	if (!icall)
		return nullptr;
	const std::string_view method(icall, strcspn(icall, "("));
	if (aliases_match_player)
		for (const IcallAlias& alias : kIcallAliases)
			if (method == alias.engine)
				return alias.registered;
	if (solved_match_player)
		for (const IcallAlias& alias : kIcallSolved)
			if (method == alias.engine)
				return alias.registered;
	return nullptr;
}

const char* known_name(const char* icall) {
	const char* registered = registered_name(icall);
	return registered ? registered : aliased_name(icall);
}

void* hook_resolve(const char* name) {
	if (void* address = il2cpp.resolve_icall(name))
		return address;
	// Misses are not logged. Il2CppInterop looks up every icall of a class at once, and the stub it
	// keeps for a miss names the icall when a mod actually calls it.
	if (const char* registered = registered_name(name))
		return il2cpp.resolve_icall(registered);
	// A name read from the game's own wrapper cannot be wrong. One from a table can, so it is logged
	const char* aliased = aliased_name(name);
	void* address = aliased ? il2cpp.resolve_icall(aliased) : nullptr;
	if (address)
		logf("icall: %s answered from a table through %s", name, aliased);
	return address;
}

// The game's wrappers keep the first address they resolve. A replacement only reaches them when it
// is made before their first call.
void hook_add(const char* name, const void* method) {
	il2cpp.add_internal_call(name, method);
	if (const char* registered = known_name(name)) {
		il2cpp.add_internal_call(registered, method);
		logf("icall: %s replaced under %s too", name, registered);
	}
}

}

void wrap_icall_lookups(FARPROC* table) {
	const bool bound = bind(table, "il2cpp_resolve_icall", il2cpp.resolve_icall) &&
	                   bind(table, "il2cpp_add_internal_call", il2cpp.add_internal_call) &&
	                   bind(table, "il2cpp_domain_get", il2cpp.domain_get) &&
	                   bind(table, "il2cpp_domain_get_assemblies", il2cpp.domain_get_assemblies) &&
	                   bind(table, "il2cpp_assembly_get_image", il2cpp.assembly_get_image) &&
	                   bind(table, "il2cpp_class_from_name", il2cpp.class_from_name) &&
	                   bind(table, "il2cpp_class_get_nested_types", il2cpp.class_get_nested_types) &&
	                   bind(table, "il2cpp_class_get_name", il2cpp.class_get_name) &&
	                   bind(table, "il2cpp_class_get_methods", il2cpp.class_get_methods) &&
	                   bind(table, "il2cpp_method_get_name", il2cpp.method_get_name) &&
	                   bind(table, "il2cpp_method_get_flags", il2cpp.method_get_flags);
	if (!bound) {
		logf("icall: an il2cpp API has no prepared address, lookups by engine name are left to il2cpp");
		return;
	}

	image_start = reinterpret_cast<uintptr_t>(g_game_assembly);
	image_end = image_start + pe::rd32(g_game_assembly, pe::rd32(g_game_assembly, 0x3c) + 24 + 56);

	// The alias names are only valid for the player they were matched in
	if (const auto* up = reinterpret_cast<const uint8_t*>(GetModuleHandleW(L"UnityPlayer.dll"))) {
		const uint32_t e = pe::rd32(up, 0x3c);
		aliases_match_player = pe::rd32(up, e + 8) == kUnityTimeDateStamp && pe::rd32(up, e + 24 + 56) == kUnitySizeOfImage;
		solved_match_player = pe::rd32(up, e + 8) == kIcallSolvedStamp;
	}
	if (!aliases_match_player || !solved_match_player)
		logf("icall: UnityPlayer is not the build the alias names were made for, hand matched %s, solved %s",
		     aliases_match_player ? "used" : "left out", solved_match_player ? "used" : "left out");

	// The export is a jump to the lookup every compiled wrapper calls
	const auto* code = reinterpret_cast<const uint8_t*>(il2cpp.resolve_icall);
	resolver = reinterpret_cast<uintptr_t>(code) + (code[0] == 0xE9 ? 5 + int32_t(pe::rd32(code, 1)) : 0);

	table[exports::find("il2cpp_resolve_icall")] = reinterpret_cast<FARPROC>(&hook_resolve);
	table[exports::find("il2cpp_add_internal_call")] = reinterpret_cast<FARPROC>(&hook_add);
	logf("icall: engine names answered through the game's wrappers, resolver at GameAssembly+0x%llX",
	     static_cast<unsigned long long>(resolver - image_start));
}

}
