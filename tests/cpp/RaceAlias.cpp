#include "RaceAliasComponentBaseStub.hpp"

namespace RegTest {

// dataIn runs on two threads (see the topology), mutates m_framesProcessed
// directly (already caught, then made atomic), and touches m_sequenceCounters
// only through a helper via a reference alias to an array element - the write
// the extractor used to miss, leaving a live race.
class RaceAlias : public RaceAliasComponentBase {
  protected:
    void dataIn_handler(U32 portNum, U32 messageId) override;
    U32 getNextMsgSequenceCount(U32 messageId);

    U32 m_sequenceCounters[8];  // written only via a reference alias in a helper
    U32 m_directCounts[8];      // written via a direct member-array-element store
    U32 m_framesProcessed;      // written directly in the handler (already caught)
};

// The missed pattern: a non-const reference bound to a member array element,
// then written through the alias. The direct member scan sees only a read of
// m_sequenceCounters at the bind; the increment is on the local `count`.
U32 RaceAlias::getNextMsgSequenceCount(U32 messageId) {
    U32& count = m_sequenceCounters[messageId];
    ++count;
    return count;
}

void RaceAlias::dataIn_handler(U32 portNum, U32 messageId) {
    ++m_framesProcessed;                       // direct member write
    m_directCounts[messageId] = portNum;       // direct member-array-element store
    (void)getNextMsgSequenceCount(messageId);  // write via helper + reference alias
}

}  // namespace RegTest
