# A queued component has no thread of its own: an active rate group drives its
# sync schedIn (which drains the queue) AND enqueues onto its async dataIn. Both
# its handlers therefore run on the rate group's thread, so a member both touch
# is NOT a two-thread race. An active component of the same shape genuinely runs
# dataIn on its own thread, so the same member there IS a race - which is how the
# test tells the queued fix apart from suppressing the finding wholesale.
module QP {
  port Sched
  port Data

  active component RateGroup {
    async input port run: Sched
    output port sched: [2] Sched
    output port data: [2] Data
  }

  queued component Worker {
    sync input port schedIn: Sched
    async input port dataIn: Data
  }

  active component ActiveWorker {
    sync input port schedIn: Sched
    async input port dataIn: Data
  }

  instance rg: RateGroup base id 0x100 \
    queue size 10 \
    stack size 1024 \
    priority 50
  instance worker: Worker base id 0x200 \
    queue size 10
  instance activeWorker: ActiveWorker base id 0x300 \
    queue size 10 \
    stack size 1024 \
    priority 40

  topology Test {
    instance rg
    instance worker
    instance activeWorker
    connections C {
      rg.sched[0] -> worker.schedIn
      rg.data[0] -> worker.dataIn
      rg.sched[1] -> activeWorker.schedIn
      rg.data[1] -> activeWorker.dataIn
    }
  }
}
