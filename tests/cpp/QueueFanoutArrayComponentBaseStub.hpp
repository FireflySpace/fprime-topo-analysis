// Named ...BaseStub rather than ...Ac because the repository ignores *Ac.* as
// autocode. The extractor keys on the ComponentBase class name, not the file.
// route_out is an output *array* invoker; whether the handler drives it with a
// single computed index or in a loop is what sizes its queue fan-out.
#ifndef QUEUE_FANOUT_ARRAY_AC_HPP
#define QUEUE_FANOUT_ARRAY_AC_HPP

namespace RegTest {

class RouterComponentBase {
  protected:
    virtual void oneIn_handler(int portNum) = 0;
    virtual void allIn_handler(int portNum) = 0;
    // Output port array [3]: an index selects which wired worker receives it.
    void route_out(int portNum, int value);
};

class WorkerComponentBase {
  protected:
    virtual void work_handler(int portNum) = 0;
    void done_out(int portNum, int value);
};

class SinkComponentBase {
  protected:
    virtual void collect_handler(int portNum) = 0;
};

}  // namespace RegTest
#endif
