#ifndef STUBS_BASE_STRINGS_STRING_SPLIT_H_
#define STUBS_BASE_STRINGS_STRING_SPLIT_H_

#include <string>
#include <vector>

namespace base {

enum WhitespaceHandling {
  KEEP_WHITESPACE,
  TRIM_WHITESPACE,
};

enum SplitResult {
  SPLIT_WANT_ALL,
  SPLIT_WANT_NONEMPTY,
};

std::vector<std::string> SplitString(
    const std::string& str,
    const std::string& separators,
    WhitespaceHandling whitespace,
    SplitResult result_type);

}  // namespace base

#endif  // STUBS_BASE_STRINGS_STRING_SPLIT_H_
