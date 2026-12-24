#pragma once

#include <cstdint>
#include <string>

#include <ndpi_api.h>

#include "zeek/Val.h"
#include "zeek/packet_analysis/protocol/ip/SessionAdapter.h"

namespace ndpi_zeek {

class NdpiTap final : public zeek::packet_analysis::TapAnalyzer {
public:
    explicit NdpiTap(ndpi_detection_module_struct* ndpi);
    ~NdpiTap() override;

    void Init() override;
    void TapPacket(const zeek::Packet& pkt, zeek::packet_analysis::PacketAction action,
                   zeek::packet_analysis::SkipReason skip_reason) override;
    void UpdateConnVal(zeek::RecordVal* conn_val) override;
    void Done() override;

private:
    void SnapshotResult();
    void ReleaseFlow();

    ndpi_detection_module_struct* ndpi_ = nullptr;
    ndpi_flow_struct* flow_ = nullptr;
    ndpi_protocol result_{};
    bool done_ = false;
    uint64_t packets_ = 0;

    std::string master_ = "Unknown";
    std::string app_ = "Unknown";
    std::string category_ = "Unspecified";
    std::string confidence_ = "Unknown";
    bool guessed_ = false;
};

}  // namespace ndpi_zeek
