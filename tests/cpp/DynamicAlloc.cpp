#include "DynamicAllocComponentBaseStub.hpp"

namespace RegTest {

Thing::Thing() : value(0) {}

class DynamicAlloc : public DynamicAllocComponentBase {
  public:
    DynamicAlloc();
    ~DynamicAlloc();

  protected:
    void newIn_handler(int portNum) override;
    void newArrayIn_handler(int portNum) override;
    void deleteIn_handler(int portNum) override;
    void mallocIn_handler(int portNum) override;
    void makeIn_handler(int portNum) override;
    void placementIn_handler(int portNum, void* storage) override;
    void cleanIn_handler(int portNum) override;

  private:
    Thing* allocThing();

    Thing* m_thing;
    int* m_array;
    int m_counter;
};

// Construction context: a one-time init allocation, reached from no handler, so
// the check classifies it INFO (topology setup legitimately allocates once).
DynamicAlloc::DynamicAlloc() : m_thing(0), m_array(0), m_counter(0) {
    this->m_thing = new Thing();
}

// Teardown context: destructors are now walked, so this `delete` is captured.
// It is reached from no runtime handler/task, so the check classifies it INFO
// (like the constructor), not a runtime hazard.
DynamicAlloc::~DynamicAlloc() {
    delete this->m_thing;
}

// A private helper the new handler calls: the closure rollup must attribute this
// heap `new` to the handler even though the handler's own body has none.
Thing* DynamicAlloc::allocThing() {
    return new Thing();
}

void DynamicAlloc::newIn_handler(int portNum) {
    this->m_thing = this->allocThing();
}

void DynamicAlloc::newArrayIn_handler(int portNum) {
    this->m_array = new int[8];
}

void DynamicAlloc::deleteIn_handler(int portNum) {
    delete this->m_thing;
    delete[] this->m_array;
}

void DynamicAlloc::mallocIn_handler(int portNum) {
    void* raw = malloc(64);
    free(raw);
}

void DynamicAlloc::makeIn_handler(int portNum) {
    std::unique_ptr<Thing> u = std::make_unique<Thing>();
    std::shared_ptr<Thing> s = std::make_shared<Thing>();
    (void)u.held;
    (void)s.held;
}

// Placement-new: in-place construction in caller-supplied storage, NOT a heap
// allocation - it must not be flagged.
void DynamicAlloc::placementIn_handler(int portNum, void* storage) {
    Thing* p = new (storage) Thing();
    (void)p;
}

// A clean handler: touches state, allocates nothing.
void DynamicAlloc::cleanIn_handler(int portNum) {
    this->m_counter = this->m_counter + 1;
}

}  // namespace RegTest
