#include "ProbeUdsWriter.h"

#include <cstdio>
#include <map>
#include <utility>

#include "zeek/threading/SerialTypes.h"
#include "zeek/util.h"

#include "writer/Config.h"

namespace probe_uds {

ProbeUdsWriter::ProbeUdsWriter(zeek::logging::WriterFrontend* frontend)
    : zeek::logging::WriterBackend(frontend, true) {}

ProbeUdsWriter::~ProbeUdsWriter() = default;

zeek::logging::WriterBackend* ProbeUdsWriter::Instantiate(
    zeek::logging::WriterFrontend* frontend) {
    return new ProbeUdsWriter(frontend);
}

void ProbeUdsWriter::Audit(const std::string& line) {
    // Writer backends run in their own thread; stderr is the only audit sink
    // that neither blocks Zeek's logging thread nor depends on the main
    // process still running.
    std::fprintf(stderr, "PROBE_UDS audit %s\n", line.c_str());
}

bool ProbeUdsWriter::DoInit(const WriterInfo& info, int num_fields,
                            const zeek::threading::Field* const* fields) {
    (void)num_fields;
    (void)fields;

    stream_ = info.path != nullptr ? info.path : "";
    if (stream_.empty()) {
        Error("PROBE_UDS: log filter has no path; the path is the connector stream name");
        return false;
    }

    std::map<std::string, std::string> values;
    for (const auto& entry : info.config) {
        values.emplace(entry.first, entry.second);
    }

    probe::writer::UdsClientConfig config;
    std::string error;
    if (!probe::writer::parse_client_config(values, stream_, config, error)) {
        Error(Fmt("PROBE_UDS: %s", error.c_str()));
        return false;
    }

    formatter_ = std::make_unique<zeek::threading::formatter::JSON>(
        this, zeek::threading::formatter::JSON::TS_EPOCH,
        /*include_unset_fields=*/false,
        zeek::threading::formatter::JSON::STRING_ESCAPE_POLICY_HEX);

    client_ = std::make_unique<probe::writer::UdsClient>(std::move(config), &ProbeUdsWriter::Audit);
    if (!client_->start(error)) {
        Error(Fmt("PROBE_UDS: %s", error.c_str()));
        client_.reset();
        return false;
    }

    std::fprintf(stderr, "PROBE_UDS writer attached: stream=%s filter=%s\n", stream_.c_str(),
                 info.filter_name.c_str());
    return true;
}

bool ProbeUdsWriter::DoWrite(int num_fields, const zeek::threading::Field* const* fields,
                             zeek::threading::Value** vals) {
    if (!client_ || !formatter_) {
        return true;
    }

    desc_.Clear();
    if (!formatter_->Describe(&desc_, num_fields, fields, vals)) {
        ++serialization_failures_;
        if (serialization_failures_ == 1 || serialization_failures_ % 1024 == 0) {
            std::fprintf(stderr,
                         "PROBE_UDS audit stream=%s event=serialization_failed count=%llu\n",
                         stream_.c_str(),
                         static_cast<unsigned long long>(serialization_failures_));
        }
        // Never disable the writer because one record could not be encoded.
        return true;
    }

    const char* bytes = reinterpret_cast<const char*>(desc_.Bytes());
    const std::size_t size = desc_.Size();
    if (size < 2 || bytes[0] != '{' || bytes[size - 1] != '}') {
        ++serialization_failures_;
        std::fprintf(stderr,
                     "PROBE_UDS audit stream=%s event=serialization_not_object count=%llu\n",
                     stream_.c_str(),
                     static_cast<unsigned long long>(serialization_failures_));
        return true;
    }

    (void)client_->enqueue(std::string(bytes, size));
    return true;
}

bool ProbeUdsWriter::DoSetBuf(bool enabled) {
    // The UDS client owns asynchronous batching; the backend itself has no
    // buffered output to toggle.
    (void)enabled;
    return true;
}

bool ProbeUdsWriter::DoFlush(double network_time) {
    (void)network_time;
    return true;
}

bool ProbeUdsWriter::DoRotate(const char* rotated_path, double open, double close,
                              bool terminating) {
    // The connector stream is not file-backed, so there is nothing to rotate.
    (void)rotated_path;
    (void)open;
    (void)close;
    (void)terminating;
    FinishedRotation();
    return true;
}

bool ProbeUdsWriter::DoFinish(double network_time) {
    (void)network_time;
    if (client_) {
        client_->finish();
        client_.reset();
    }
    formatter_.reset();
    return true;
}

bool ProbeUdsWriter::DoHeartbeat(double network_time, double current_time) {
    (void)network_time;
    (void)current_time;
    if (client_) {
        client_->emit_periodic_audit();
    }
    return true;
}

}  // namespace probe_uds
