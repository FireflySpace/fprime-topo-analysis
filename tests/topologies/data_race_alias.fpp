# Two spontaneous sources (like two Svc::LinuxTimer cycle roots) each drive the
# sync input framer.dataIn, so two distinct threads reach it. dataIn mutates
# m_sequenceCounters only through a helper via a reference alias to an array
# element (see tests/cpp/RaceAlias.cpp); with the extractor's alias-write fix
# that member is now seen as written, so the two-thread reach is a real race.
module RegTest {
  port Data
  passive component SrcA {
    output port out: Data
  }
  passive component SrcB {
    output port out: Data
  }
  passive component RaceAlias {
    sync input port dataIn: Data
  }
  instance srcA: SrcA base id 0x100
  instance srcB: SrcB base id 0x200
  instance framer: RaceAlias base id 0x300
  topology Test {
    instance srcA
    instance srcB
    instance framer
    connections C {
      srcA.out -> framer.dataIn
      srcB.out -> framer.dataIn
    }
  }
}
