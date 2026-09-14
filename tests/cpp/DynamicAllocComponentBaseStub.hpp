// Named ...BaseStub rather than ...Ac because the repository ignores *Ac.* as
// autocode. The extractor keys the component on the ...ComponentBase name.
#ifndef DYNAMIC_ALLOC_AC_HPP
#define DYNAMIC_ALLOC_AC_HPP

// Freestanding stub: declare the allocation operators ourselves (no <new>), so
// the fixture exercises the AST detection without pulling real system headers.
// The two-argument form is placement new - in-place construction in caller
// storage, which the audit must NOT treat as a heap allocation.
void* operator new(unsigned long size);
void* operator new[](unsigned long size);
void operator delete(void* ptr) noexcept;
void operator delete[](void* ptr) noexcept;
void* operator new(unsigned long size, void* place) noexcept;

// The C allocator/deallocator free functions. The bare spelling is what the
// audit matches, so std::malloc / std::free share it.
extern "C" {
void* malloc(unsigned long size);
void free(void* ptr);
}

// Minimal std::make_unique / std::make_shared: they heap-allocate their managed
// object, so a call to either is an allocation site.
namespace std {
template <class T>
class unique_ptr {
  public:
    T* held;
};
template <class T>
class shared_ptr {
  public:
    T* held;
};
template <class T, class... Args>
unique_ptr<T> make_unique(Args... args);
template <class T, class... Args>
shared_ptr<T> make_shared(Args... args);
}  // namespace std

namespace RegTest {

struct Thing {
    int value;
    Thing();
};

class DynamicAllocComponentBase {
  protected:
    virtual void newIn_handler(int portNum) = 0;
    virtual void newArrayIn_handler(int portNum) = 0;
    virtual void deleteIn_handler(int portNum) = 0;
    virtual void mallocIn_handler(int portNum) = 0;
    virtual void makeIn_handler(int portNum) = 0;
    virtual void placementIn_handler(int portNum, void* storage) = 0;
    virtual void cleanIn_handler(int portNum) = 0;
};

}  // namespace RegTest
#endif
