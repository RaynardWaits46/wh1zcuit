#pragma once

#include <freertos/FreeRTOS.h>
#include <freertos/portmacro.h>

#include <cstddef>

namespace recon {

template <typename Record, std::size_t Capacity>
class PendingBuffer {
 public:
  // Keep the fill callback bounded and nonblocking; it runs under the spinlock.
  template <typename FillRecord>
  bool push(FillRecord&& fillRecord) {
    bool pushed = false;
    portENTER_CRITICAL(&dataMux);
    if (count < static_cast<int>(Capacity)) {
      fillRecord(records[count++]);
      pushed = true;
    }
    portEXIT_CRITICAL(&dataMux);
    return pushed;
  }

  int drain(Record (&batch)[Capacity]) {
    portENTER_CRITICAL(&dataMux);
    const int drained = count;
    for (int i = 0; i < drained; i++) batch[i] = records[i];
    count = 0;
    portEXIT_CRITICAL(&dataMux);
    return drained;
  }

  // Reset only after the callback has stopped and before it is restarted.
  void reset() { count = 0; }

 private:
  portMUX_TYPE dataMux = portMUX_INITIALIZER_UNLOCKED;
  Record records[Capacity];
  int count = 0;
};

}  // namespace recon
