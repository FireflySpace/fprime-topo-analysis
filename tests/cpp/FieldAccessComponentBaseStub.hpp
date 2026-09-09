// Named ...BaseStub rather than ...Ac because the repository ignores *Ac.* as
// autocode. The extractor keys on the ComponentBase class name, not the file.
#ifndef FIELD_ACCESS_AC_HPP
#define FIELD_ACCESS_AC_HPP

namespace RegTest {

// A state type using F''s const/non-const accessor overload: get_inner() is
// non-const and returns a mutable reference, yet callers use it to read.
class Inner {
  public:
    int get_value() const;  // const accessor
    void set_value(int v);  // mutator
};

class State {
  public:
    Inner& get_inner();              // non-const: hands out a mutable reference
    const Inner& get_inner() const;  // const overload
    void reset();                    // mutator returning void
};

class FieldAccessComponentBase {
  protected:
    virtual void writeIn_handler(int portNum) = 0;
    virtual int readIn_handler(int portNum) = 0;
    State m_state;
};

}  // namespace RegTest
#endif
