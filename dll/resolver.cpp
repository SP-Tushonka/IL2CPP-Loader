#include "runtime.h"
#include "../src/export_lookup.h"
#include "../src/guards.h"
#include <limits>
#include <vector>

namespace loader::bridge {
namespace {

uint8_t* arena = nullptr;
std::vector<FARPROC> resolved;
constexpr size_t kSlotSize = 128;

// Use the established VirtualAlloc path on Windows and Wine/Proton. No dependency
// on VirtualAlloc2 or an OS-version heuristic. Integer arithmetic avoids forming
// pointers outside an allocation while searching the address space.
uint8_t* alloc_near(uint8_t* anchor, size_t size) {
	SYSTEM_INFO info{};
	GetSystemInfo(&info);
	const uintptr_t step = info.dwAllocationGranularity;
	if (!step)
		return nullptr;
	const uintptr_t base = reinterpret_cast<uintptr_t>(anchor) & ~(step - 1);
	const uintptr_t minimum = reinterpret_cast<uintptr_t>(info.lpMinimumApplicationAddress);
	const uintptr_t maximum = reinterpret_cast<uintptr_t>(info.lpMaximumApplicationAddress);
	for (uintptr_t delta = step; delta < 0x70000000; delta += step) {
		for (int side = 0; side < 2; ++side) {
			if ((!side && delta > base) || (side && delta > maximum - base))
				continue;
			const uintptr_t candidate = side ? base + delta : base - delta;
			if (candidate < minimum || candidate > maximum || size > maximum - candidate)
				continue;
			auto* memory = static_cast<uint8_t*>(VirtualAlloc(reinterpret_cast<void*>(candidate), size,
			                                                  MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
			if (memory)
				return memory;
		}
	}
	return nullptr;
}

} // namespace

bool build_thunks() {
	if (arena)
		return true;
	if (!exports::sorted() || guards::kCount > std::numeric_limits<size_t>::max() / kSlotSize) {
		logf("api: invalid generated table order or size");
		return false;
	}
	const size_t arena_size = kSlotSize * guards::kCount;
	auto* memory = arena_size ? alloc_near(g_game_assembly, arena_size) : nullptr;
	if (arena_size && !memory) {
		logf("api: no memory near GameAssembly for the guard thunks");
		return false;
	}
	std::vector<FARPROC> addresses(exports::kCount);
	for (size_t i = 0; i < exports::kCount; ++i)
		if (!exports::kTable[i].guarded)
			addresses[i] = reinterpret_cast<FARPROC>(g_game_assembly + exports::kTable[i].rva);

	bool valid = true;
	size_t direct = 0;
	for (size_t i = 0; valid && i < guards::kCount; ++i) {
		const auto& thunk = guards::kThunks[i];
		const size_t index = exports::find(thunk.name);
		if (index == exports::kCount || addresses[index] || !exports::kTable[index].guarded ||
		    thunk.code_size > sizeof(thunk.code) || thunk.code_size + 12 > kSlotSize) {
			valid = false;
			break;
		}
		auto* at = memory + i * kSlotSize;
		memcpy(at, thunk.code, thunk.code_size);
		auto* tail = at + thunk.code_size;
		const uintptr_t target = reinterpret_cast<uintptr_t>(g_game_assembly) + thunk.target_rva;
		const int64_t displacement = int64_t(target) - int64_t(reinterpret_cast<uintptr_t>(tail + 5));
		if (thunk.direct) {
			// Interop inspects this near jump. An indirect fallback changes its meaning.
			if (displacement < INT32_MIN || displacement > INT32_MAX) {
				valid = false;
				break;
			}
			const int32_t relative = static_cast<int32_t>(displacement);
			tail[0] = 0xE9;
			memcpy(tail + 1, &relative, sizeof(relative));
			++direct;
		} else {
			tail[0] = 0x48;
			tail[1] = 0xB8;
			memcpy(tail + 2, &target, sizeof(target));
			tail[10] = 0xFF;
			tail[11] = 0xE0;
		}
		addresses[index] = reinterpret_cast<FARPROC>(at);
	}
	DWORD old;
	if (valid && memory)
		valid = VirtualProtect(memory, arena_size, PAGE_EXECUTE_READ, &old) &&
		        FlushInstructionCache(GetCurrentProcess(), memory, arena_size);
	if (!valid) {
		if (memory)
			VirtualFree(memory, 0, MEM_RELEASE);
		logf("api: invalid thunk or executable-memory finalization failed");
		return false;
	}
	wrap_icall_lookups(addresses.data());
	resolved.swap(addresses);
	arena = memory;
	logf("api: %zu guard thunks built at %p, %zu of them a near jump to the API's body", guards::kCount,
	     static_cast<void*>(arena), direct);
	return true;
}

Lookup recovered(HMODULE module, LPCSTR name, const char* who) {
	if (!g_game_assembly || reinterpret_cast<uint8_t*>(module) != g_game_assembly || !name ||
	    IS_INTRESOURCE(name))
		return {false, nullptr};
	const size_t index = exports::find(name);
	if (index == exports::kCount)
		return {false, nullptr};
	const FARPROC address = index < resolved.size() ? resolved[index] : nullptr;
	if (!address) {
		logf("api: %s wants %s, which has no prepared address and is refused", who, name);
		SetLastError(ERROR_PROC_NOT_FOUND);
	}
	return {true, address};
}

} // namespace loader::bridge
