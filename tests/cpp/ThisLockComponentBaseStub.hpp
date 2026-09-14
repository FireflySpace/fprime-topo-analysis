// Named ...BaseStub rather than ...Ac because the repository ignores *Ac.* as
// autocode. Exercises the held-lock model's guarded-mutex and ScopeLock spans:
//   - this->lock()/this->unLock() resolve to the generated Component::lock(),
//     which takes the guarded-port mutex, so the model tags the span <guarded>.
//   - Os::ScopeLock holds an explicit mutex for the extent of its block only, so
//     a port called before the block (outside the span) is not held under it.
#ifndef THIS_LOCK_AC_HPP
#define THIS_LOCK_AC_HPP

#include "AtomicStub.hpp"  // Os::Mutex / Os::ScopeLock stand-ins

namespace RegTest {

class LockerComponentBase {
  protected:
    virtual void readIn_handler(int portNum) = 0;
    virtual void commitIn_handler(int portNum) = 0;
    virtual void scopedIn_handler(int portNum) = 0;
    void inLock_out(int portNum);
    void outLock_out(int portNum);
    // The generated Component::lock()/unLock() take m_guardedPortMutex; a
    // this->lock() call resolves here, so the model tags its span <guarded>.
    void lock();
    void unLock();
};

}  // namespace RegTest
#endif
