#ifndef STUBS_BASE_DEBUG_STACK_TRACE_H_
#define STUBS_BASE_DEBUG_STACK_TRACE_H_

namespace base {
namespace debug {

class StackTrace {
 public:
  StackTrace();
  void Print() const;
};

}  // namespace debug
}  // namespace base

#endif  // STUBS_BASE_DEBUG_STACK_TRACE_H_
