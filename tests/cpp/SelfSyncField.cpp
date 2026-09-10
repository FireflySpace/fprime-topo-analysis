#include "SelfSyncFieldComponentBaseStub.hpp"

namespace RegTest {

class SelfSync : public SelfSyncComponentBase {
  protected:
    void writeIn_handler(int portNum) override;
};

void SelfSync::writeIn_handler(int portNum) {
    this->m_guarded.value = portNum;                // self-synchronized member and its field
    this->m_atomicPackedB = this->m_atomicPackedA;  // whole access of atomic-packaging members
    this->m_plain = portNum;                        // an ordinary field
}

}  // namespace RegTest
