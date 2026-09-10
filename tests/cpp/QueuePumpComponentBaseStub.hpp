// Named ...BaseStub rather than ...Ac because the repository ignores *Ac.* as
// autocode. The extractor keys on the ComponentBase class name, not the file.
#ifndef QUEUEPUMP_AC_HPP
#define QUEUEPUMP_AC_HPP

namespace RegTest {

// A queued component: a message queue but no thread of its own. A scheduler
// input drains the queue by calling the generated doDispatch(); the async
// input's handler therefore runs on whatever thread does that draining, not on
// a thread of the component's own.
class QueuePumpComponentBase {
  protected:
    virtual void schedIn_handler(int portNum) = 0;
    virtual void dataIn_handler(int portNum) = 0;
    int doDispatch();  // generated: block until one message is dequeued, dispatch it
    int m_count;
};

}  // namespace RegTest
#endif
