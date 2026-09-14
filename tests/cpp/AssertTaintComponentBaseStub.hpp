// Named ...BaseStub rather than ...Ac because the repository ignores *Ac.* as
// autocode. The extractor keys on the ComponentBase class name, not the file.
#ifndef ASSERT_TAINT_AC_HPP
#define ASSERT_TAINT_AC_HPP

// FW_ASSERT expands to a ternary in F' (the FW_FILENAME_ASSERT form): the
// condition is a real AST sub-expression, which is what the extractor now walks
// for decl/type-based taint. The stub reproduces that expansion so the fixture
// exercises the AST path, not the source-text fallback.
namespace Fw {
void SwAssert(const char* file, long line);
void SwAssert(const char* file, long arg1, long line);
}  // namespace Fw
#define FW_ASSERT_FIRST_ARG(ARG_0, ...) ARG_0
#define FW_ASSERT_NO_FIRST_ARG(ARG_0, ...) __VA_ARGS__
#define FW_ASSERT(...)                                 \
    ((FW_ASSERT_FIRST_ARG(__VA_ARGS__, 0)) ? ((void)0) \
                                           : (Fw::SwAssert(__FILE__, FW_ASSERT_NO_FIRST_ARG(__VA_ARGS__, __LINE__))))

typedef unsigned long size_t;
typedef long FwAssertArgType;
namespace std {
template <class T>
struct numeric_limits {
    static T max();
};
}  // namespace std
// Asserts a value fits a type - its argument is metadata (a buffer size), so it
// must not be treated as payload taint.
#define FW_ASSERT_NO_OVERFLOW(value, T) \
    FW_ASSERT((value) <= std::numeric_limits<T>::max(), static_cast<FwAssertArgType>(value))

#define NUM_SLOTS 8
#define START_BYTE 0x7E

namespace RegTest {

// Stands in for Fw::Buffer. getData()/getSize() return FSW-set metadata (the
// pointer and byte length); deserialize() and indexing getData() read the
// attacker-controlled payload bytes.
class Buffer {
  public:
    unsigned char* getData() const;
    unsigned getSize() const;
    int deserialize(int& out);
};

// One internal-state slot; its `index` field deliberately shares the name of a
// command argument (below) to exercise the name-collision guard.
struct Slot {
    int index;
    int priority;
};

class AssertTaintComponentBase {
  protected:
    // (e) A command handler: opCode/cmdSeq are framework args, monitorId is the
    // command argument (external, operator-supplied).
    virtual void RESET_MONITOR_cmdHandler(int opCode, int cmdSeq, int monitorId) = 0;
    // (c) A command whose argument is named `index` - the same name as
    // Slot::index, which the assert reads through a local subscript.
    virtual void PRIORITIZE_cmdHandler(int opCode, int cmdSeq, int index) = 0;
    // (a) A byte-stream data handler; its asserts read only buffer metadata.
    virtual void dataIn_handler(int portNum, Buffer& recvBuffer) = 0;
    // (b) A byte-stream data handler; its asserts read the buffer payload.
    virtual void frameIn_handler(int portNum, Buffer& frame) = 0;
    // (d) A handler that reads FSW parameters and asserts on them.
    virtual void configIn_handler(int portNum) = 0;
    // A rate-group handler with no external input in its condition.
    virtual void schedIn_handler(int portNum) = 0;

    // Generated parameter getters: reading a param is a resolvable call.
    int paramGet_GAIN(int& valid);
    int paramGet_LIMIT(int& valid);

    int m_limit;
    Slot m_slots[NUM_SLOTS];
};

}  // namespace RegTest
#endif
