#include "TempRhsWriteComponentBaseStub.hpp"

namespace RegTest {

class TempRhsWrite : public TempRhsWriteComponentBase {
  protected:
    void schedIn_handler(int portNum) override;
};

// Every assignment here has a temporary RHS, so clang wraps each statement in
// ExprWithCleanups. The write must still be attributed to the member - before
// the fix each looked read-only (a phantom read), hiding any writer and its
// race.
void TempRhsWrite::schedIn_handler(int portNum) {
    this->m_time = this->getTime();   // by-value call return
    this->m_accum = Accum(portNum);   // constructor temporary
    this->m_config = {portNum, 0};    // braced-init temporary
    this->m_vec += Vec(portNum);      // compound-assign, temporary RHS, returns ref
}

}  // namespace RegTest
