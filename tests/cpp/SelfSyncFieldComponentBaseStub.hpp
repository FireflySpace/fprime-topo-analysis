// Named ...BaseStub rather than ...Ac because the repository ignores *Ac.* as
// autocode. The extractor keys on the ComponentBase class name, not the file.
#ifndef SELF_SYNC_AC_HPP
#define SELF_SYNC_AC_HPP

namespace Os {
class Mutex {};  // stand-in: only its type spelling matters to the extractor
}  // namespace Os

namespace Utils {
template <typename T>
class Atomic {  // stand-in wrapper: only its "Atomic<...>" spelling matters
    T m_v;
};
}  // namespace Utils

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
    // A named type whose mutable state is an atomic; the rest is set once. A
    // member of it self-synchronizes on access just like the mutex-packaging
    // struct - this is the config-struct-with-atomic-index shape.
    struct AtomicPacked {
        Utils::Atomic<int> count;
        int label;
    };
    AtomicPacked m_atomicPackedA;
    AtomicPacked m_atomicPackedB;
    int m_plain;  // an ordinary racy field
};

}  // namespace RegTest
#endif
