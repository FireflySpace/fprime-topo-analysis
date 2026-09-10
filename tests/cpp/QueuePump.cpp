#include "QueuePumpComponentBaseStub.hpp"

namespace RegTest {

class QueuePump : public QueuePumpComponentBase {
  protected:
    void schedIn_handler(int portNum) override;
    void dataIn_handler(int portNum) override;
    void drain();
};

void QueuePump::drain() {
    this->doDispatch();  // pumping reached through a helper must still be seen
}

// The scheduler input drains the queue: doDispatch() runs one queued message.
// It also bumps a counter, which is why this handler and the async one below
// touch the same field - the case that used to look like a two-thread race.
void QueuePump::schedIn_handler(int portNum) {
    this->m_count = this->m_count + 1;
    this->drain();
}

// A plain async handler: runs on the drain thread, and does not pump.
void QueuePump::dataIn_handler(int portNum) {
    this->m_count = portNum;
}

}  // namespace RegTest
