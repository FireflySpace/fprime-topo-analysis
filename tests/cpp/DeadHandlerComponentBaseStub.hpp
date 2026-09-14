// Named ...BaseStub rather than ...Ac because the repository ignores *Ac.*
// as autocode. The extractor keys on the ComponentBase class name, not the file.
#ifndef DEAD_HANDLER_AC_HPP
#define DEAD_HANDLER_AC_HPP

namespace RegTest {

class BiquadComponentBase {
  protected:
    virtual void pushIn_handler(int portNum) = 0;
    virtual void getFilteredSignal_handler(int portNum) = 0;
    void getSourceSignal_out(int portNum);
};

}  // namespace RegTest
#endif
