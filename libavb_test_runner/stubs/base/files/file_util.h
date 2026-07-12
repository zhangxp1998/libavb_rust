#ifndef STUBS_BASE_FILES_FILE_UTIL_H_
#define STUBS_BASE_FILES_FILE_UTIL_H_

#include <string>
#include <cstdint>

namespace base {

class FilePath {
 public:
  FilePath() = default;
  FilePath(const char* path) : path_(path) {}
  FilePath(const std::string& path) : path_(path) {}
  const std::string& value() const { return path_; }
 private:
  std::string path_;
};

class File {
 public:
  enum Flags {
    FLAG_OPEN = 1 << 0,
    FLAG_READ = 1 << 1,
    FLAG_WRITE = 1 << 2,
  };

  struct Info {
    int64_t size = 0;
  };

  File() : fd_(-1) {}
  File(const FilePath& path, uint32_t flags);
  ~File();

  bool IsValid() const;
  void Close();
  bool SetLength(int64_t length);
  int Read(int64_t offset, char* data, int size);

 private:
  int fd_;
};

bool GetFileSize(const FilePath& path, int64_t* size);
bool GetFileInfo(const FilePath& path, File::Info* stats);
int ReadFile(const FilePath& path, char* data, int size);
int WriteFile(const FilePath& path, const char* data, int size);
bool AppendToFile(const FilePath& path, const char* data, int size);
bool DeleteFile(const FilePath& path, bool recursive);
bool ReadFileToString(const FilePath& path, std::string* output);

}  // namespace base

#endif  // STUBS_BASE_FILES_FILE_UTIL_H_
