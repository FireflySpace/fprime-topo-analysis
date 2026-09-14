// Named ...BaseStub rather than ...Ac because the repository ignores *Ac.*
// as autocode. The extractor keys on the ComponentBase class name, not the file.
#ifndef PORT_GUARD_AC_HPP
#define PORT_GUARD_AC_HPP

// FW_ASSERT expands to a ternary whose condition is a real AST sub-expression -
// so isConnected_<port> inside it is seen as the reboot trigger, not a guard.
namespace Fw {
void SwAssert(const char* file, long line);
}  // namespace Fw
#define FW_ASSERT_FIRST_ARG(ARG_0, ...) ARG_0
#define FW_ASSERT_NO_FIRST_ARG(ARG_0, ...) __VA_ARGS__
#define FW_ASSERT(...)                                 \
    ((FW_ASSERT_FIRST_ARG(__VA_ARGS__, 0)) ? ((void)0) \
                                           : (Fw::SwAssert(__FILE__, FW_ASSERT_NO_FIRST_ARG(__VA_ARGS__, __LINE__))))

namespace RegTest {

class PortGuardComponentBase {
  protected:
    virtual void gIn_handler(int portNum) = 0;
    void alwaysOut_out(int portNum);
    void maybeOut_out(int portNum);
    void guardedOut_out(int portNum);
    void assertedOut_out(int portNum);
    bool isConnected_guardedOut_OutputPort(int portNum);
    bool isConnected_assertedOut_OutputPort(int portNum);
};

}  // namespace RegTest
#endif
