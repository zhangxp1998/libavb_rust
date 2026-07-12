#include "android-base/file.h"
#include "android-base/stringprintf.h"
#include "base/files/file_util.h"
#include "base/strings/string_split.h"
#include "base/strings/string_util.h"
#include "base/debug/stack_trace.h"

#include <gtest/gtest.h>
#include <stdarg.h>
#include <unistd.h>
#include <limits.h>
#include <libgen.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fstream>
#include <sstream>
#include <vector>
#include <cctype>
#include <filesystem>

// android::base implementation
namespace android {
namespace base {

bool ReadFileToString(const std::string& path, std::string* content) {
    std::ifstream stream(path);
    if (!stream.is_open()) return false;
    std::stringstream buffer;
    buffer << stream.rdbuf();
    *content = buffer.str();
    return true;
}

bool WriteStringToFile(const std::string& content, const std::string& path) {
    std::ofstream stream(path);
    if (!stream.is_open()) return false;
    stream << content;
    return true;
}

std::string GetExecutableDirectory() {
    char buf[PATH_MAX];
    ssize_t len = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (len != -1) {
        buf[len] = '\0';
        std::string original_path(buf);
        std::string dir = dirname(buf);
        fprintf(stderr, "DEBUG: GetExecutableDirectory() readlink: '%s', dirname: '%s'\n", original_path.c_str(), dir.c_str());
        
        // List directory contents
        fprintf(stderr, "DEBUG: Listing contents of '%s':\n", dir.c_str());
        try {
            for (const auto& entry : std::filesystem::directory_iterator(dir)) {
                fprintf(stderr, "  %s (exists: %d)\n", entry.path().filename().string().c_str(), std::filesystem::exists(entry.path()));
            }
        } catch (const std::exception& e) {
            fprintf(stderr, "  Failed to list directory: %s\n", e.what());
        }
        
        return dir;
    }
    fprintf(stderr, "DEBUG: GetExecutableDirectory() readlink failed\n");
    return ".";
}

std::string StringPrintf(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    va_list ap_copy;
    va_copy(ap_copy, ap);
    int size = vsnprintf(nullptr, 0, fmt, ap_copy);
    va_end(ap_copy);
    if (size < 0) {
        va_end(ap);
        return "";
    }
    std::vector<char> buf(size + 1);
    vsnprintf(buf.data(), buf.size(), fmt, ap);
    va_end(ap);
    return std::string(buf.data(), size);
}

}  // namespace base
}  // namespace android

// base implementation
namespace base {

File::File(const FilePath& path, uint32_t flags) {
    int oflags = 0;
    if ((flags & FLAG_READ) && (flags & FLAG_WRITE)) {
        oflags = O_RDWR;
    } else if (flags & FLAG_READ) {
        oflags = O_RDONLY;
    } else if (flags & FLAG_WRITE) {
        oflags = O_WRONLY;
    }
    fd_ = open(path.value().c_str(), oflags);
}

File::~File() {
    Close();
}

bool File::IsValid() const {
    return fd_ != -1;
}

void File::Close() {
    if (fd_ != -1) {
        close(fd_);
        fd_ = -1;
    }
}

bool File::SetLength(int64_t length) {
    if (fd_ == -1) return false;
    return ftruncate(fd_, length) == 0;
}

int File::Read(int64_t offset, char* data, int size) {
    if (fd_ == -1) return -1;
    return pread(fd_, data, size, offset);
}

bool GetFileSize(const FilePath& path, int64_t* size) {
    struct stat st;
    if (stat(path.value().c_str(), &st) != 0) return false;
    *size = st.st_size;
    return true;
}

bool GetFileInfo(const FilePath& path, File::Info* stats) {
    struct stat st;
    if (stat(path.value().c_str(), &st) != 0) return false;
    stats->size = st.st_size;
    return true;
}

int ReadFile(const FilePath& path, char* data, int size) {
    int fd = open(path.value().c_str(), O_RDONLY);
    if (fd == -1) return -1;
    int bytes_read = read(fd, data, size);
    close(fd);
    return bytes_read;
}

int WriteFile(const FilePath& path, const char* data, int size) {
    int fd = open(path.value().c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0666);
    if (fd == -1) return -1;
    int bytes_written = write(fd, data, size);
    close(fd);
    return bytes_written;
}

bool AppendToFile(const FilePath& path, const char* data, int size) {
    int fd = open(path.value().c_str(), O_WRONLY | O_CREAT | O_APPEND, 0666);
    if (fd == -1) return false;
    int bytes_written = write(fd, data, size);
    close(fd);
    return bytes_written == size;
}

bool DeleteFile(const FilePath& path, bool recursive) {
    std::error_code ec;
    if (recursive) {
        std::filesystem::remove_all(path.value(), ec);
    } else {
        std::filesystem::remove(path.value(), ec);
    }
    return !ec;
}

bool ReadFileToString(const FilePath& path, std::string* output) {
    return android::base::ReadFileToString(path.value(), output);
}

std::vector<std::string> SplitString(
    const std::string& str,
    const std::string& separators,
    WhitespaceHandling whitespace,
    SplitResult result_type) {
    std::vector<std::string> result;
    size_t last_pos = 0;
    while (last_pos < str.size()) {
        size_t pos = str.find_first_of(separators, last_pos);
        if (pos == std::string::npos) {
            pos = str.size();
        }
        std::string token = str.substr(last_pos, pos - last_pos);
        if (whitespace == TRIM_WHITESPACE) {
            size_t first = token.find_first_not_of(" \t\r\n");
            if (first != std::string::npos) {
                size_t last = token.find_last_not_of(" \t\r\n");
                token = token.substr(first, last - first + 1);
            } else {
                token = "";
            }
        }
        if (result_type == SPLIT_WANT_ALL || !token.empty()) {
            result.push_back(token);
        }
        last_pos = pos + 1;
    }
    if (last_pos == str.size() && result_type == SPLIT_WANT_ALL) {
        result.push_back("");
    }
    return result;
}

bool TrimWhitespaceASCII(
    const std::string& input,
    TrimPositions positions,
    std::string* output) {
    size_t first = 0;
    if (positions & TRIM_LEADING) {
        first = input.find_first_not_of(" \t\r\n");
        if (first == std::string::npos) {
            *output = "";
            return true;
        }
    }
    size_t last = input.size() - 1;
    if (positions & TRIM_TRAILING) {
        size_t idx = input.find_last_not_of(" \t\r\n");
        if (idx != std::string::npos) {
            last = idx;
        }
    }
    if (first > last) {
        *output = "";
    } else {
        *output = input.substr(first, last - first + 1);
    }
    return true;
}

bool StartsWith(
    const std::string& str,
    const std::string& search,
    CompareCase case_sensitivity) {
    if (str.size() < search.size()) return false;
    if (case_sensitivity == CompareCase::SENSITIVE) {
        return str.compare(0, search.size(), search) == 0;
    } else {
        for (size_t i = 0; i < search.size(); ++i) {
            if (std::tolower(str[i]) != std::tolower(search[i])) {
                return false;
            }
        }
        return true;
    }
}

namespace debug {
StackTrace::StackTrace() {}
void StackTrace::Print() const {}
}  // namespace debug

}  // namespace base

// Helper function to run Google Test
extern "C" int run_all_gtests() {
    int argc = 1;
    char* argv[] = {(char*)"gtest", nullptr};
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}


