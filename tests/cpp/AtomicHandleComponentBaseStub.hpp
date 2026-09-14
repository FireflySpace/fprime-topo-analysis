// Named ...BaseStub rather than ...Ac because the repository ignores *Ac.* as
// autocode. The extractor keys on the ComponentBase class name, not the file.
#ifndef ATOMIC_HANDLE_AC_HPP
#define ATOMIC_HANDLE_AC_HPP

#include "AtomicStub.hpp"  // Utils::Atomic / LockedAccess stand-ins

namespace RegTest {

class AtomicCallerComponentBase {
  protected:
    virtual void run_handler(int portNum) = 0;
    void toGuard_out(int portNum);
};

class GuardComponentBase {
  protected:
    virtual void gIn_handler(int portNum) = 0;
};

}  // namespace RegTest
#endif
