# An ABBA deadlock between m_paramLock and the guarded-port mutex of one
# component (tests/cpp/ParamLockCycle.cpp). Two threads drive it:
#
#   rateDriver -> paramLoop.schedIn (guarded) : holds the guarded mutex, then
#         paramGet_RATE takes m_paramLock                (guarded -> param)
#   cmdSrc -> SET_RATE -> parameterUpdated (m_paramLock) -> loopOut -> applyIn
#         (guarded)                                      (param -> guarded)
#
# parameterUpdated runs on the command-dispatch thread, distinct from the
# scheduler thread. Expected: a lock-order ABBA spanning the parameter lock and
# the guarded-port mutex.
module RegTest {
  port Sched

  active component RateDriver {
    async input port wake: Sched
    output port sched: Sched
  }

  active component CmdSource {
    async input port run: Sched
    output port cmdOut: Fw.Cmd
  }

  passive component ParamLoop {
    guarded input port schedIn: Sched
    guarded input port applyIn: Sched
    output port loopOut: Sched

    command recv port CmdIn
    command reg port CmdReg
    command resp port CmdResp

    param get port prmGetOut
    param set port prmSetOut

    param RATE: U32 default 1
  }

  instance rateDriver: RateDriver base id 0x100 queue size 10 stack size 1024 priority 50
  instance cmdSrc: CmdSource base id 0x200 queue size 10 stack size 1024 priority 40
  instance paramLoop: ParamLoop base id 0x300

  topology Test {
    instance rateDriver
    instance cmdSrc
    instance paramLoop

    connections C {
      rateDriver.sched -> paramLoop.schedIn
      cmdSrc.cmdOut -> paramLoop.CmdIn
      paramLoop.loopOut -> paramLoop.applyIn
    }
  }
}
