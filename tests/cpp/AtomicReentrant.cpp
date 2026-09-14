#include "AtomicReentrantComponentBaseStub.hpp"

namespace RegTest {

class Reent : public ReentComponentBase {
  protected:
    void run_handler(int portNum) override;

    Utils::Atomic<AtomicValue> m_state;
};

// Two locked handles on the same mutex-backed atomic in one full-expression: the
// inner m_state->read() re-locks m_state's Os::Mutex while the outer
// m_state->update(..) still holds it. Os::Mutex is not recursive, so this
// self-deadlocks the moment the statement runs.
void Reent::run_handler(int portNum) {
    this->m_state->update(this->m_state->read());
}

}  // namespace RegTest
