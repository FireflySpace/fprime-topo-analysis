# A passive cycle source (like Svc::LinuxTimer): it emits a connected output
# port from a loop main() runs, not from any input handler, so it is a thread
# root. worker.cycleIn must resolve to <thread:SP.timer>, and the unconnected
# worker.unused must resolve to no thread at all - never <unknown>.
module SP {
  port P
  passive component Timer {
    output port cycleOut: P
  }
  passive component Worker {
    sync input port cycleIn: P
    sync input port unused: P
  }
  instance timer: Timer base id 0x100
  instance worker: Worker base id 0x200
  topology Test {
    instance timer
    instance worker
    connections C {
      timer.cycleOut -> worker.cycleIn
    }
  }
}
