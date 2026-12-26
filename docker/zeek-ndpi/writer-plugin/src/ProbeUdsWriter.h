// Zeek WriterBackend that ships each log record as one SPK-01 DATA frame to
// the probe-connector over a Unix domain socket (no stdout, tmpfs or file
// tailing involved).
//
// DoWrite() runs on Zeek's logging backend thread and only serializes the
// record plus an in-memory enqueue. Networking, reconnects, response
// validation and queue accounting live in UdsClient's sender/reader threads.

#pragma once

#include <cstdint>
#include <memory>
#include <string>

#include "zeek/Desc.h"
#include "zeek/logging/WriterBackend.h"
#include "zeek/threading/formatters/JSON.h"

#include "writer/UdsClient.h"

namespace probe_uds {

class ProbeUdsWriter final : public zeek::logging::WriterBackend {
public:
    explicit ProbeUdsWriter(zeek::logging::WriterFrontend* frontend);
    ~ProbeUdsWriter() override;

    static zeek::logging::WriterBackend* Instantiate(zeek::logging::WriterFrontend* frontend);

protected:
    bool DoInit(const WriterInfo& info, int num_fields,
                const zeek::threading::Field* const* fields) override;
    bool DoWrite(int num_fields, const zeek::threading::Field* const* fields,
                 zeek::threading::Value** vals) override;
    bool DoSetBuf(bool enabled) override;
    bool DoFlush(double network_time) override;
    bool DoRotate(const char* rotated_path, double open, double close,
                  bool terminating) override;
    bool DoFinish(double network_time) override;
    bool DoHeartbeat(double network_time, double current_time) override;

private:
    static void Audit(const std::string& line);

    std::string stream_;
    std::unique_ptr<probe::writer::UdsClient> client_;
    std::unique_ptr<zeek::threading::formatter::JSON> formatter_;
    zeek::ODesc desc_;
    std::uint64_t serialization_failures_ = 0;
};

}  // namespace probe_uds
