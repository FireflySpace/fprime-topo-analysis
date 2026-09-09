// Named ...BaseStub rather than ...Ac because the repository ignores *Ac.* as
// autocode. The extractor keys on the ComponentBase class name, not the file.
#ifndef SELF_SYNC_AC_HPP
#define SELF_SYNC_AC_HPP

namespace Os {
class Mutex {};  // stand-in: only its type spelling matters to the extractor
}  // namespace Os

namespace RegTest {

class SelfSyncComponentBase {
  protected:
    virtual void writeIn_handler(int portNum) = 0;
    // An anonymous struct that packages its own mutex, locked on every access:
    // one self-synchronized unit, like an atomic. Its fields have no owner name.
    struct {
        Os::Mutex mutex;
        int value;
    } m_guarded;
    int m_plain;  // an ordinary racy field
};

}  // namespace RegTest
#endif
