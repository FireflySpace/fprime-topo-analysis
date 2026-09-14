#include "ThisLockComponentBaseStub.hpp"

namespace RegTest {

class Locker : public LockerComponentBase {
  protected:
    void readIn_handler(int portNum) override;
    void commitIn_handler(int portNum) override;
    void scopedIn_handler(int portNum) override;

    int m_data;          // an ordinary member, mutated under this->lock()
    Os::Mutex m_mutex;   // an explicit component mutex (impl-declared)
};

// A guarded input-port handler: the framework holds the guarded mutex around it,
// so this reads m_data under <guarded>. The C++ does not show the port kind, so
// the model records no explicit span here (the topology layer adds <guarded>).
void Locker::readIn_handler(int portNum) {
    (void)this->m_data;
}

// this->lock()/this->unLock() take the guarded-port mutex, so m_data written
// between them is held under <guarded> - the commit-staged-under-lock shape.
void Locker::commitIn_handler(int portNum) {
    this->lock();
    this->m_data = portNum;
    this->unLock();
}

// An Os::ScopeLock holds m_mutex for its block only: outLock is called before
// the block (not under the mutex), inLock inside it (under the mutex) - the
// out-call-before-lock, out-call-under-lock shape.
void Locker::scopedIn_handler(int portNum) {
    this->outLock_out(portNum);
    {
        Os::ScopeLock lock(m_mutex);
        this->inLock_out(portNum);
    }
}

}  // namespace RegTest
