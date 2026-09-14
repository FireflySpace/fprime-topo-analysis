#include "FrameSinkComponentBaseStub.hpp"

namespace RegTest {

// A concrete detector with NO ComponentBase. Its detect() is reached only via
// FrameSink's FrameDetector* pointer - the cross-component interface dispatch
// the override map now models (Svc::FrameDetector::detect -> the concrete detector).
class CustomDetector : public FrameDetector {
  public:
    Status detect(const CircularBuffer& data, FwSizeType& size_out) const override;

  private:
    bool validateCrc(const CircularBuffer& data, FwSizeType frameSize) const;
};

FrameDetector::Status CustomDetector::detect(const CircularBuffer& data,
                                             FwSizeType& size_out) const {
    FwSizeType frameSize = data.get_allocated_size();
    // Hands the byte-stream buffer `data` to validateCrc, which activates it as a
    // byte-stream parser so its frameSize assert rolls up to the handler.
    (void)this->validateCrc(data, frameSize);
    size_out = frameSize;
    return FRAME_DETECTED;
}

bool CustomDetector::validateCrc(const CircularBuffer& data, FwSizeType frameSize) const {
    // A runt frame trips this -> FATAL/reboot. frameSize is derived from the
    // attacker byte stream, so it must surface as a byte-stream input assert.
    FW_ASSERT(frameSize >= MIN_FRAME);
    return data.get_allocated_size() == frameSize;
}

class FrameSink : public FrameSinkComponentBase {
  protected:
    void dataIn_handler(int portNum, Buffer& buffer) override;
    void processRing();
    U32 nextSeq(U16 msgId);
};

void FrameSink::dataIn_handler(int portNum, Buffer& buffer) {
    this->m_ring.serialize(buffer.getData(), buffer.getSize());
    this->processRing();
    // A scalar-arg helper call: msgId is FSW-set (not a buffer), so nextSeq is
    // NOT byte-stream activated and its assert must not roll up.
    U16 msgId = this->m_counter;
    (void)this->nextSeq(msgId);
}

// The non-buffer middle edge: dataIn passes no buffer to processRing, yet the
// detect() call below hands it a CircularBuffer, so detection is still reached
// and activated - the roll-up must not require an unbroken buffer-arg chain.
void FrameSink::processRing() {
    FwSizeType size_out = 0;
    (void)this->m_detector->detect(this->m_ring, size_out);
}

// A scalar-arg helper: msgId is FSW-set (an FSW-set message-id shape), so
// this bound-check assert must NOT roll up as a byte-stream false positive.
U32 FrameSink::nextSeq(U16 msgId) {
    FW_ASSERT(msgId < SEQ_SIZE);
    return msgId;
}

}  // namespace RegTest
