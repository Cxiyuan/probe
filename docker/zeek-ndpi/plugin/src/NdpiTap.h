#pragma once

#include "zeek/Val.h"
#include "zeek/packet_analysis/protocol/ip/SessionAdapter.h"

namespace ndpi_zeek {

// M0 placeholder tap. It only counts packets so the workflow can prove that
// the plugin is loaded, the tap analyzer is invoked, and UpdateConnVal() can
// reach conn.log. M1 replaces the counter with an nDPI flow.
class NdpiTap final : public zeek::packet_analysis::TapAnalyzer {
public:
    NdpiTap() = default;

    void TapPacket(const zeek::Packet& pkt, zeek::packet_analysis::PacketAction action,
                   zeek::packet_analysis::SkipReason skip_reason) override;
    void UpdateConnVal(zeek::RecordVal* conn_val) override;

private:
    zeek_uint_t packets_ = 0;
};

}  // namespace ndpi_zeek
