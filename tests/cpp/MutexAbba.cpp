#include "MutexAbbaComponentBaseStub.hpp"

namespace RegTest {

class MutexA : public MutexAComponentBase {
  protected:
    void gIn_handler(int portNum) override;
    void gIn2_handler(int portNum) override;
};

class MutexB : public MutexBComponentBase {
  protected:
    void sIn_handler(int portNum) override;
    void tIn_handler(int portNum) override;

    Os::Mutex m_lock;  // an explicit component mutex, not the guarded-port one
};

// Both guarded handlers reach B's sync port, which locks m_lock: A's guarded
// mutex is held while B's explicit mutex is taken (guarded -> mutex).
void MutexA::gIn_handler(int portNum) {
    this->toB_out(portNum);
}
void MutexA::gIn2_handler(int portNum) {
    this->toB_out(portNum);
}

// The sync port only locks m_lock and returns - a leaf acquisition.
void MutexB::sIn_handler(int portNum) {
    this->m_lock.lock();
    this->m_lock.unLock();
}

// The other port locks m_lock and then calls back into A's guarded port, taking
// A's guarded mutex with m_lock held (mutex -> guarded). The two orders close a
// cycle two threads can drive against each other.
void MutexB::tIn_handler(int portNum) {
    this->m_lock.lock();
    this->toA_out(portNum);
    this->m_lock.unLock();
}

}  // namespace RegTest
