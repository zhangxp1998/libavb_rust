#ifndef STUBS_ANDROID_BASE_FILE_H_
#define STUBS_ANDROID_BASE_FILE_H_

#include <string>
#include <unistd.h>
#include <limits.h>

namespace android {
namespace base {

bool ReadFileToString(const std::string& path, std::string* content);
bool WriteStringToFile(const std::string& content, const std::string& path);
std::string GetExecutableDirectory();

}  // namespace base
}  // namespace android

#endif  // STUBS_ANDROID_BASE_FILE_H_
