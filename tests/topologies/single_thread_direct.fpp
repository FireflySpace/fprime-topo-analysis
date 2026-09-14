# The single-thread directive on a COMPONENT's own sync port, written trailing
# the declaration (the other supported position). Two producer threads reach
# sink.dataIn -> ERROR. Proves the check does not need the interface-import path.
module ST {
  port Data
  active component Producer {
    async input port kick: Data
    output port out: Data
  }
  passive component Sink {
    sync input port dataIn: Data  # fprime-lint single-thread
  }
  instance prodA: Producer base id 0x100 queue size 10 stack size 1024 priority 50
  instance prodB: Producer base id 0x200 queue size 10 stack size 1024 priority 60
  instance sink: Sink base id 0x300
  topology Test {
    instance prodA
    instance prodB
    instance sink
    connections C {
      prodA.out -> sink.dataIn
      prodB.out -> sink.dataIn
    }
  }
}
