// Named ...BaseStub rather than ...Ac because the repository ignores *Ac.* as
// autocode. The extractor keys on the ComponentBase class name, not the file.
#ifndef MUTEX_ABBA_AC_HPP
#define MUTEX_ABBA_AC_HPP

#include "AtomicStub.hpp"  // Os::Mutex stand-in

namespace RegTest {

class MutexAComponentBase {
  protected:
    virtual void gIn_handler(int portNum) = 0;
    virtual void gIn2_handler(int portNum) = 0;
    void toB_out(int portNum);
};

class MutexBComponentBase {
  protected:
    virtual void sIn_handler(int portNum) = 0;
    virtual void tIn_handler(int portNum) = 0;
    void toA_out(int portNum);
};

}  // namespace RegTest
#endif
