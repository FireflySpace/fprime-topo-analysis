// Named ...BaseStub rather than ...Ac because the repository ignores *Ac.* as
// autocode. The extractor keys on the ComponentBase class name, not the file.
#ifndef FRAME_SINK_AC_HPP
#define FRAME_SINK_AC_HPP

// FW_ASSERT expands to a ternary whose condition is a real AST sub-expression -
// the shape the extractor walks for decl/type taint (see AssertTaint stub).
namespace Fw {
void SwAssert(const char* file, long line);
}  // namespace Fw
#define FW_ASSERT_FIRST_ARG(ARG_0, ...) ARG_0
#define FW_ASSERT_NO_FIRST_ARG(ARG_0, ...) __VA_ARGS__
#define FW_ASSERT(...)                                 \
    ((FW_ASSERT_FIRST_ARG(__VA_ARGS__, 0)) ? ((void)0) \
                                           : (Fw::SwAssert(__FILE__, FW_ASSERT_NO_FIRST_ARG(__VA_ARGS__, __LINE__))))

namespace RegTest {

typedef unsigned long FwSizeType;
typedef unsigned char U8;
typedef unsigned short U16;
typedef unsigned int U32;

// The minimum frame length; a runt frame below this trips validateCrc's assert.
static const FwSizeType MIN_FRAME = 5;
// A bound on the sequence-counter table; the scalar-arg assert checks it.
static const U16 SEQ_SIZE = 256;

// A byte stream the component owns: bytes accumulate here from the input buffer.
class CircularBuffer {
  public:
    FwSizeType get_allocated_size() const;
    void serialize(const U8* data, FwSizeType size);
};

// The incoming frame buffer (external, attacker-controlled bytes).
class Buffer {
  public:
    U8* getData() const;
    FwSizeType getSize() const;
};

// An abstract frame-detector interface with NO ComponentBase - never modeled as
// a component. Its detect() is reached only through a FrameDetector* virtual
// call, which libclang resolves to this abstract base (no body).
class FrameDetector {
  public:
    enum Status { FRAME_DETECTED, NO_FRAME };
    virtual ~FrameDetector();
    virtual Status detect(const CircularBuffer& data, FwSizeType& size_out) const = 0;
};

class FrameSinkComponentBase {
  protected:
    virtual void dataIn_handler(int portNum, Buffer& buffer) = 0;
    CircularBuffer m_ring;
    FrameDetector* m_detector;
    U16 m_counter;
};

}  // namespace RegTest
#endif
