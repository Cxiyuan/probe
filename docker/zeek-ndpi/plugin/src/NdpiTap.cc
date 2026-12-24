#include "NdpiTap.h"

#include "zeek/ID.h"

namespace ndpi_zeek {

void NdpiTap::TapPacket(const zeek::Packet& pkt, zeek::packet_analysis::PacketAction action,
                        zeek::packet_analysis::SkipReason skip_reason) {
    (void)pkt;
    (void)action;
    (void)skip_reason;
    ++packets_;
}

void NdpiTap::UpdateConnVal(zeek::RecordVal* conn_val) {
    if ( conn_val == nullptr )
        return;

    const int offset = zeek::id::connection->FieldOffset("ndpi_m0_packets");
    if ( offset < 0 )
        return;

    conn_val->Assign(offset, zeek::val_mgr->Count(packets_));
}

}  // namespace ndpi_zeek
