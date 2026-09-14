# Regression for FTA-70202: a 1-of-N router must not be counted as an N-way
# fan-out (tests/cpp/QueueFanoutArray.cpp).
#
# router.route is an output port array [3], each entry wired to a distinct
# worker whose sync handler forwards to the shared sink (queue size 2):
#
#   oneIn - dispatches through route with a single computed index -> one worker
#           replies -> 1 message onto sink (below the queue): NOT flagged
#   allIn - loops over route[0..2] -> all three workers reply -> 3 messages onto
#           sink (over the queue): flagged FTA-70202
#
# The same 1-of-N shape as a command dispatcher whose handler dispatches through
# a single computed index, not a loop over every wired component.
module RegTest {
  port P

  active component Router {
    async input port oneIn: P
    async input port allIn: P
    output port route: [3] P
  }

  passive component Worker {
    sync input port work: P
    output port done: P
  }

  active component Sink {
    async input port collect: P
  }

  instance router: Router base id 0x100 queue size 10 stack size 4096 priority 50
  instance w0: Worker base id 0x200
  instance w1: Worker base id 0x300
  instance w2: Worker base id 0x400
  instance sink: Sink base id 0x500 queue size 2 stack size 4096 priority 40

  topology QueueFanoutArray {
    instance router
    instance w0
    instance w1
    instance w2
    instance sink

    connections C {
      router.route[0] -> w0.work
      router.route[1] -> w1.work
      router.route[2] -> w2.work
      w0.done -> sink.collect
      w1.done -> sink.collect
      w2.done -> sink.collect
    }
  }
}
