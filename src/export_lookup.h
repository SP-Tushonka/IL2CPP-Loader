#pragma once
#include "exports.h"
#include <cstring>

namespace exports {

// guardscan emits names in strcmp order. Keep lookup allocation-free after startup.
inline size_t find(const char* name) {
	size_t first = 0, last = kCount;
	while (first < last) {
		const size_t middle = first + (last - first) / 2;
		const int order = strcmp(name, kTable[middle].name);
		if (order == 0)
			return middle;
		if (order < 0)
			last = middle;
		else
			first = middle + 1;
	}
	return kCount;
}

inline bool sorted() {
	for (size_t i = 1; i < kCount; ++i)
		if (strcmp(kTable[i - 1].name, kTable[i].name) >= 0)
			return false;
	return true;
}

} // namespace exports
