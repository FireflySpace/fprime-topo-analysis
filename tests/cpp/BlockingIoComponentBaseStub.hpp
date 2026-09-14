// Named ...BaseStub rather than ...Ac because the repository ignores *Ac.* as
// autocode. The extractor keys the component on the ...ComponentBase name.
#ifndef BLOCKING_IO_AC_HPP
#define BLOCKING_IO_AC_HPP

// Freestanding stubs for the blocking free functions the fixture calls. They are
// free functions (FUNCTION_DECL), not methods, so the extractor records them as
// a critical-section cost signal - a same-named member helper would not count.
extern "C" {
void* fopen(const char* path, const char* mode);
unsigned long fread(void* ptr, unsigned long size, unsigned long n, void* stream);
int fclose(void* stream);
}

namespace RegTest {

class BlockingIoComponentBase {
  protected:
    // Scheduled through a guarded port in the topology: its critical section
    // does real file I/O.
    virtual void loadIn_handler(int portNum) = 0;
    // A trivial getter: no blocking work.
    virtual void getIn_handler(int portNum) = 0;
};

}  // namespace RegTest

#endif
