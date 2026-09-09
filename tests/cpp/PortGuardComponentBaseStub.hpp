// Named ...BaseStub rather than ...Ac because the repository ignores *Ac.*
// as autocode. The extractor keys on the ComponentBase class name, not the file.
#ifndef PORT_GUARD_AC_HPP
#define PORT_GUARD_AC_HPP

namespace RegTest {

class PortGuardComponentBase {
  protected:
    virtual void gIn_handler(int portNum) = 0;
    void alwaysOut_out(int portNum);
    void maybeOut_out(int portNum);
    void guardedOut_out(int portNum);
    bool isConnected_guardedOut_OutputPort(int portNum);
};

}  // namespace RegTest
#endif
