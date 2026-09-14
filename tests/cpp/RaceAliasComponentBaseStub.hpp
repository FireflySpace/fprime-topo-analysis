// Named ...BaseStub rather than ...Ac because the repository ignores *Ac.* as
// autocode. The extractor keys on the ComponentBase class name, not the file.
#ifndef RACE_ALIAS_AC_HPP
#define RACE_ALIAS_AC_HPP

namespace RegTest {

typedef unsigned int U32;

class RaceAliasComponentBase {
  protected:
    // dataIn is a sync input in the topology, so it runs on its caller's thread.
    virtual void dataIn_handler(U32 portNum, U32 messageId) = 0;
};

}  // namespace RegTest
#endif
