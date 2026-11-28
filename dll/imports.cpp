#include "runtime.h"
#include <array>
#include <cstring>

namespace loader {
namespace {

struct ModuleView {
	uint8_t* base;
	size_t size;

	bool contains(size_t offset, size_t length) const {
		return offset <= size && length <= size - offset;
	}
	const char* string(size_t offset) const {
		return contains(offset, 1) && memchr(base + offset, 0, size - offset)
		           ? reinterpret_cast<const char*>(base + offset)
		           : nullptr;
	}
};

} // namespace

bool write_ptr(void** slot, void* value) {
	DWORD old;
	if (!VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old))
		return false;
	InterlockedExchangePointer(reinterpret_cast<void* volatile*>(slot), value);
	DWORD ignored;
	return VirtualProtect(slot, sizeof(void*), old, &ignored) != FALSE;
}

void** find_iat_slot(HMODULE module, const char* dll, const char* name, void* replacement) {
	if (!module)
		return nullptr;
	auto* base = reinterpret_cast<uint8_t*>(module);
	MEMORY_BASIC_INFORMATION region{};
	if (!VirtualQuery(base, &region, sizeof(region)) || region.State != MEM_COMMIT ||
	    region.Protect & (PAGE_NOACCESS | PAGE_GUARD) || region.RegionSize < sizeof(IMAGE_DOS_HEADER))
		return nullptr;
	auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
	if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < sizeof(IMAGE_DOS_HEADER))
		return nullptr;
	if (size_t(dos->e_lfanew) > region.RegionSize ||
	    sizeof(IMAGE_NT_HEADERS64) > region.RegionSize - dos->e_lfanew)
		return nullptr;
	auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
	if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
		return nullptr;
	ModuleView image{base, nt->OptionalHeader.SizeOfImage};
	if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_IMPORT)
		return nullptr;
	const auto dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
	if (!dir.VirtualAddress || !image.contains(dir.VirtualAddress, dir.Size))
		return nullptr;

	for (size_t offset = dir.VirtualAddress;
	     offset + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= size_t(dir.VirtualAddress) + dir.Size;
	     offset += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
		const auto* imp = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(base + offset);
		if (!imp->Name)
			break;
		const char* imported_dll = image.string(imp->Name);
		if (!imported_dll || _stricmp(imported_dll, dll) != 0)
			continue;
		if (!imp->FirstThunk)
			return nullptr;

		// With no name thunk, FirstThunk contains resolved addresses, not name RVAs.
		const auto imported_module = GetModuleHandleA(imported_dll);
		const auto address =
		    !imp->OriginalFirstThunk && imported_module ? GetProcAddress(imported_module, name) : nullptr;
		for (size_t i = 0;; ++i) {
			const size_t slot_offset = size_t(imp->FirstThunk) + i * sizeof(IMAGE_THUNK_DATA64);
			if (!image.contains(slot_offset, sizeof(IMAGE_THUNK_DATA64)))
				return nullptr;
			auto* slot = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + slot_offset);
			if (!slot->u1.Function)
				break;
			if (!imp->OriginalFirstThunk) {
				if ((address && slot->u1.Function == reinterpret_cast<uintptr_t>(address)) ||
				    (replacement && slot->u1.Function == reinterpret_cast<uintptr_t>(replacement)))
					return reinterpret_cast<void**>(&slot->u1.Function);
				continue;
			}
			const size_t name_offset = size_t(imp->OriginalFirstThunk) + i * sizeof(IMAGE_THUNK_DATA64);
			if (!image.contains(name_offset, sizeof(IMAGE_THUNK_DATA64)))
				return nullptr;
			const auto* thunk = reinterpret_cast<const IMAGE_THUNK_DATA64*>(base + name_offset);
			if (!thunk->u1.AddressOfData)
				break;
			if (IMAGE_SNAP_BY_ORDINAL64(thunk->u1.Ordinal))
				continue;
			if (!image.contains(thunk->u1.AddressOfData, sizeof(WORD) + 1))
				return nullptr;
			const char* imported_name = image.string(size_t(thunk->u1.AddressOfData) + sizeof(WORD));
			if (imported_name && strcmp(imported_name, name) == 0)
				return reinterpret_cast<void**>(&slot->u1.Function);
		}
	}
	return nullptr;
}

int hook_imports(HMODULE module, const char* tag, Import* table, int count) {
	PreserveLastError preserve;
	struct Pending {
		void** slot;
		void* original;
		void* previous_real;
		bool installed;
	};
	std::array<Pending, 32> pending{};
	if (count < 0 || size_t(count) > pending.size())
		return 0;

	// Validate the whole group before writing. Reinstallation must keep the true original.
	for (int i = 0; i < count; ++i) {
		auto& p = pending[i];
		p.slot = find_iat_slot(module, table[i].dll, table[i].name, table[i].hook);
		if (!p.slot || (*p.slot == table[i].hook && (!*table[i].real || *table[i].real == table[i].hook))) {
			logf("%s: cannot prepare import %s!%s, no imports changed", tag, table[i].dll, table[i].name);
			return 0;
		}
		p.original = *p.slot;
		p.previous_real = *table[i].real;
		p.installed = p.original == table[i].hook;
	}
	for (int i = 0; i < count; ++i) {
		auto& p = pending[i];
		if (p.installed)
			continue;
		*table[i].real = p.original;
		if (write_ptr(p.slot, table[i].hook))
			continue;
		const DWORD error = GetLastError();
		bool restored = true;
		for (int j = i; j >= 0; --j) {
			if (pending[j].installed)
				continue;
			if (!write_ptr(pending[j].slot, pending[j].original)) {
				restored = false;
			} else {
				*table[j].real = pending[j].previous_real;
			}
		}
		logf("%s: import write failed (err %lu), rollback %s", tag, error, restored ? "complete" : "failed");
		return 0;
	}
	logf("%s: %d/%d imports hooked", tag, count, count);
	return count;
}

bool write_code(void* at, const void* bytes, size_t size, const char* what) {
	DWORD old;
	if (!VirtualProtect(at, size, PAGE_EXECUTE_READWRITE, &old)) {
		logf("patch: VirtualProtect failed for %s (err %lu)", what, GetLastError());
		return false;
	}
	memcpy(at, bytes, size);
	DWORD ignored;
	const bool restored = VirtualProtect(at, size, old, &ignored) != FALSE;
	const bool flushed = FlushInstructionCache(GetCurrentProcess(), at, size) != FALSE;
	if (!restored || !flushed)
		logf("patch: could not finalize %s", what);
	return restored && flushed;
}

} // namespace loader
