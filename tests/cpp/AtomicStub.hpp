// Shared stand-ins for the deadlock fixtures: an Os::Mutex whose spelling the
// extractor recognizes as a lock, and a mutex-backed Utils::Atomic whose
// operator() / operator-> hand out a lock-holding LockedAccess proxy. Only the
// shapes the extractor keys on matter (the "...mutex" type name, the "atomic<"
// type name, and the operator-> / operator() members). Written to parse under
// -std=c++11: LockedAccess is used only as a temporary (operator-> chain), never
// copied into a local, so it needs no C++17 guaranteed copy elision here.
#ifndef ATOMIC_STUB_HPP
#define ATOMIC_STUB_HPP

namespace Os {
class Mutex {
  public:
    void lock();
    void unLock();
};
class ScopeLock {
  public:
    explicit ScopeLock(Mutex&) {}
};
}  // namespace Os

namespace Utils {
namespace AtomicInternal {
// Holds the atomic's Os::Mutex for its lifetime and exposes the guarded value.
template <typename V>
class LockedAccess {
    Os::ScopeLock m_lock;
    V* m_value;

  public:
    LockedAccess(V& value, Os::Mutex& mutex) : m_lock(mutex), m_value(&value) {}
    V* operator->() const { return this->m_value; }
    V& operator*() const { return *this->m_value; }
};
}  // namespace AtomicInternal

// Mutex-backed subset of the real Utils::Atomic: operator() / operator-> return a
// LockedAccess that holds m_mutex, so a call made through the handle runs under
// that mutex.
template <typename T>
class Atomic {
    T m_value;
    mutable Os::Mutex m_mutex;

  public:
    Atomic() {}
    AtomicInternal::LockedAccess<T> operator->() {
        return AtomicInternal::LockedAccess<T>(this->m_value, this->m_mutex);
    }
    AtomicInternal::LockedAccess<T> operator()() {
        return AtomicInternal::LockedAccess<T>(this->m_value, this->m_mutex);
    }
    T load() const {
        Os::ScopeLock lock(this->m_mutex);
        return this->m_value;
    }
};
}  // namespace Utils

// A value type held inside an Atomic, with mutating and reading methods reached
// through the locked handle.
struct AtomicValue {
    int slot;
    void update(int v);
    int read() const;
};

#endif  // ATOMIC_STUB_HPP
