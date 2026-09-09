#include "PortGuardComponentBaseStub.hpp"

namespace RegTest {

class PortGuard : public PortGuardComponentBase {
  protected:
    void gIn_handler(int portNum) override;
};

// alwaysOut runs on every call; maybeOut only inside a branch; guardedOut is
// isConnected-guarded. Only alwaysOut is an unconditional port invocation.
void PortGuard::gIn_handler(int portNum) {
    this->alwaysOut_out(portNum);
    if (portNum > 0) {
        this->maybeOut_out(portNum);
    }
    if (this->isConnected_guardedOut_OutputPort(portNum)) {
        this->guardedOut_out(portNum);
    }
}

}  // namespace RegTest
