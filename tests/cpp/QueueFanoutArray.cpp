#include "QueueFanoutArrayComponentBaseStub.hpp"

namespace RegTest {

class Router : public RouterComponentBase {
  protected:
    void oneIn_handler(int portNum) override;
    void allIn_handler(int portNum) override;
};

// A single computed index: exactly one wired route entry fires at run time, so
// this reaches just one worker (and thence one message to the sink), whatever
// the array width. The queue-fanout count must be 1, not the wired-index count.
void Router::oneIn_handler(int portNum) {
    this->route_out(portNum % 3, portNum);
}

// A loop over the array drives every wired index, so this really does fan out
// to all three workers - and the count must reflect the full width.
void Router::allIn_handler(int portNum) {
    for (int i = 0; i < 3; ++i) {
        this->route_out(i, portNum);
    }
}

class Worker : public WorkerComponentBase {
  protected:
    void work_handler(int portNum) override;
};

// Each worker forwards to the shared sink, so the workers' replies converge on
// one queue - that is where a mis-sized fan-out would show up.
void Worker::work_handler(int portNum) {
    this->done_out(0, portNum);
}

class Sink : public SinkComponentBase {
  protected:
    void collect_handler(int portNum) override;
};

void Sink::collect_handler(int portNum) {}

}  // namespace RegTest
