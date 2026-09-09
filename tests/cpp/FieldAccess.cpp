#include "FieldAccessComponentBaseStub.hpp"

namespace RegTest {

class FieldAccess : public FieldAccessComponentBase {
  protected:
    void writeIn_handler(int portNum) override;
    int readIn_handler(int portNum) override;
};

// Genuine writes: a discarded mutation statement, and a chained mutator whose
// outermost call is non-const.
void FieldAccess::writeIn_handler(int portNum) {
    this->m_state.reset();                          // discarded -> write
    this->m_state.get_inner().set_value(portNum);   // outermost set_value -> write
}

// Pure reads through the non-const accessor overload. The extractor must not
// call m_state written just because get_inner() is non-const: the chain ends in
// a const read, and the bound reference is only read.
int FieldAccess::readIn_handler(int portNum) {
    int v = this->m_state.get_inner().get_value();  // outermost const -> read
    const Inner& r = this->m_state.get_inner();      // consumed reference -> read
    return v + r.get_value() + portNum;
}

}  // namespace RegTest
