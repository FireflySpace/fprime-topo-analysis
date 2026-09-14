#include "BlockingIoComponentBaseStub.hpp"

namespace RegTest {

class BlockingIo : public BlockingIoComponentBase {
  protected:
    void loadIn_handler(int portNum) override;
    void getIn_handler(int portNum) override;

  private:
    int readFile();

    int m_value;
};

// A helper that does blocking file I/O; the closure rollup must attribute these
// calls to loadIn_handler even though its own body only calls the helper.
int BlockingIo::readFile() {
    void* f = fopen("/data/input.dat", "r");
    char buf[16];
    fread(buf, 1, sizeof(buf), f);
    fclose(f);
    return 0;
}

void BlockingIo::loadIn_handler(int portNum) {
    (void)portNum;
    this->m_value = this->readFile();
}

// Trivial: touches state only, no blocking work.
void BlockingIo::getIn_handler(int portNum) {
    (void)portNum;
    this->m_value = this->m_value + 1;
}

}  // namespace RegTest
