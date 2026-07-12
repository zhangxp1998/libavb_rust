#ifndef STUBS_BASE_STRINGS_STRING_UTIL_H_
#define STUBS_BASE_STRINGS_STRING_UTIL_H_

#include <string>

namespace base {

enum TrimPositions {
  TRIM_NONE = 0,
  TRIM_LEADING = 1 << 0,
  TRIM_TRAILING = 1 << 1,
  TRIM_ALL = TRIM_LEADING | TRIM_TRAILING,
};

enum class CompareCase {
  SENSITIVE,
  INSENSITIVE_ASCII,
};

bool TrimWhitespaceASCII(
    const std::string& input,
    TrimPositions positions,
    std::string* output);

bool StartsWith(
    const std::string& str,
    const std::string& search,
    CompareCase case_sensitivity);

}  // namespace base

#endif  // STUBS_BASE_STRINGS_STRING_UTIL_H_
