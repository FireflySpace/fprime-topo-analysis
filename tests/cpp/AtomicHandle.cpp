#include "AtomicHandleComponentBaseStub.hpp"

namespace RegTest {

class AtomicCaller : public AtomicCallerComponentBase {
  protected:
    void run_handler(int portNum) override;

    Utils::Atomic<AtomicValue> m_state;
};

class Guard : public GuardComponentBase {
  protected:
    void gIn_handler(int portNum) override;
};

// The output port is invoked inside the locked handle's full-expression (the
// LockedAccess temporary from m_state-> lives until the statement ends), so
// toGuard is called with m_state's mutex held. toGuard reaches Guard's guarded
// port, so the atomic's mutex is held while Guard's guarded mutex is taken.
void AtomicCaller::run_handler(int portNum) {
    this->toGuard_out(this->m_state->read());
}

void Guard::gIn_handler(int portNum) {}

}  // namespace RegTest
