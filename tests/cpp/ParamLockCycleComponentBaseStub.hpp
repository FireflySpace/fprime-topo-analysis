// Named ...BaseStub rather than ...Ac because the repository ignores *Ac.* as
// autocode. The extractor keys on the ComponentBase class name, not the file.
#ifndef PARAM_LOCK_CYCLE_AC_HPP
#define PARAM_LOCK_CYCLE_AC_HPP

namespace RegTest {

typedef unsigned int U32;
typedef unsigned int FwPrmIdType;

class RateDriverComponentBase {
  protected:
    virtual void wake_handler(int portNum) = 0;
    void sched_out(int portNum);
};

class ParamLoopComponentBase {
  protected:
    virtual void schedIn_handler(int portNum) = 0;
    virtual void applyIn_handler(int portNum) = 0;
    // Framework parameter hooks: parameterUpdated runs under m_paramLock, reached
    // from the SET_<PARAM> command path.
    virtual void parameterUpdated(FwPrmIdType id);
    virtual void parametersLoaded();
    // paramGet_<NAME> takes m_paramLock to read the parameter.
    U32 paramGet_RATE(U32& valid);
    void loopOut_out(int portNum);
};

}  // namespace RegTest
#endif
