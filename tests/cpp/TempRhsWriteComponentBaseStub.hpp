// Named ...BaseStub rather than ...Ac because the repository ignores *Ac.* as
// autocode. The extractor keys on the ComponentBase class name, not the file.
#ifndef TEMP_RHS_WRITE_AC_HPP
#define TEMP_RHS_WRITE_AC_HPP

namespace RegTest {

// Value types whose assignment/compound-assignment operators return a reference
// (F''s idiom, e.g. Fw::Time& operator=). Each has a user-declared destructor so
// that assigning a *temporary* RHS forces clang to wrap the full-expression in
// ExprWithCleanups (surfaced as UNEXPOSED_EXPR) - the shape that used to hide the
// write behind the "returns a reference => read" heuristic.

class Time {
  public:
    Time();
    ~Time();
    Time& operator=(const Time&);
};

class Accum {
  public:
    Accum();
    explicit Accum(int seed);
    ~Accum();
    Accum& operator=(const Accum&);
};

// An Eigen-like vector: operator+= returns a reference, and the temporary RHS
// (an expression template / ctor) forces the cleanup wrap.
class Vec {
  public:
    Vec();
    explicit Vec(int x);
    ~Vec();
    Vec& operator+=(const Vec&);
};

// A plain aggregate (still an aggregate in C++11 with a user-declared dtor), so
// m_config = {a, b} assigns a braced temporary through the implicit operator=.
struct Config {
    int mode;
    int flags;
    ~Config();
};

class TempRhsWriteComponentBase {
  protected:
    virtual void schedIn_handler(int portNum) = 0;
    Time getTime();  // non-const, returns a Time by value (a temporary)

    Time m_time;
    Accum m_accum;
    Config m_config;
    Vec m_vec;
};

}  // namespace RegTest
#endif
