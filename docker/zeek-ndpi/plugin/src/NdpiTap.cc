#include "NdpiTap.h"

#include <cstring>
#include <limits>

#include "zeek/ID.h"

namespace ndpi_zeek {

namespace {

std::string NameOr(const char* value, const char* fallback) {
    if ( value == nullptr || value[0] == '\0' )
        return fallback;

    return value;
}

uint16_t ReadBigEndian16(const unsigned char* data) {
    return static_cast<uint16_t>((static_cast<uint16_t>(data[0]) << 8) | data[1]);
}

// Returns the L3 buffer and the number of readable L3 bytes. Zeek's cap_len
// is the captured length of the whole frame, so it must be used as an upper
// bound even when the IP header advertises a larger length.
bool GetL3Buffer(const zeek::Packet& pkt, const unsigned char*& data, unsigned short& length) {
    if ( pkt.ip_hdr == nullptr || pkt.data == nullptr || pkt.cap_len == 0 )
        return false;

    const auto* ip4 = reinterpret_cast<const unsigned char*>(pkt.ip_hdr->IP4_Hdr());
    const auto* ip6 = reinterpret_cast<const unsigned char*>(pkt.ip_hdr->IP6_Hdr());
    const unsigned char* l3 = ip4 != nullptr ? ip4 : ip6;

    if ( l3 == nullptr )
        return false;

    uint64_t available = 0;

    if ( pkt.ip_hdr->Reassembled() ) {
        // Zeek reassembled IP fragments into a separate buffer and made
        // cap_len cover it, but pkt.data still points at the last fragment.
        available = pkt.cap_len;
    }
    else {
        const uintptr_t frame_begin = reinterpret_cast<uintptr_t>(pkt.data);
        const uintptr_t l3_addr = reinterpret_cast<uintptr_t>(l3);
        const uintptr_t frame_end = frame_begin + pkt.cap_len;

        if ( l3_addr < frame_begin || l3_addr >= frame_end )
            return false;

        available = frame_end - l3_addr;
    }

    // Do not use IP_Hdr::HdrLen() for IPv4 or TotalLen() for either family:
    // those accessors dereference the struct ip/ip6_hdr pointer, which lives
    // at the link-layer payload offset and is not necessarily aligned.
    uint64_t header_len = 0;
    uint64_t declared_len = 0;
    if ( ip4 != nullptr ) {
        if ( available < 4 )
            return false;

        header_len = static_cast<uint64_t>(l3[0] & 0x0f) * 4;
        declared_len = ReadBigEndian16(l3 + 2);

        // IPv4 with TSO/GSO may have a zero total-length field. In that case
        // the captured bytes are the only trustworthy length.
        if ( declared_len == 0 && ! pkt.ip_hdr->Reassembled() )
            declared_len = available;
    }
    else {
        if ( available < 6 )
            return false;

        // HdrLen() only consults Zeek's parsed IPv6 header chain, not the
        // unaligned packet buffer, and includes IPv6 extension headers.
        header_len = pkt.ip_hdr->HdrLen();
        declared_len = 40 + ReadBigEndian16(l3 + 4);
    }

    if ( header_len == 0 )
        return false;

    if ( pkt.ip_hdr->Reassembled() ) {
        // Keep the bound valid even if Zeek's reassembly accounting changes:
        // cap_len is the only capture-level upper bound available here.
        if ( declared_len == 0 || declared_len > pkt.cap_len )
            return false;
        available = declared_len;
    }

    uint64_t usable = declared_len < available ? declared_len : available;
    if ( usable < header_len )
        return false;

    // ndpi_detection_process_packet() takes an unsigned short length.
    constexpr uint64_t max_packet_len = std::numeric_limits<unsigned short>::max();
    if ( usable > max_packet_len )
        usable = max_packet_len;
    if ( usable < header_len )
        return false;

    data = l3;
    length = static_cast<unsigned short>(usable);
    return true;
}

}  // namespace

NdpiTap::NdpiTap(ndpi_detection_module_struct* ndpi) : ndpi_(ndpi) {}

NdpiTap::~NdpiTap() { ReleaseFlow(); }

void NdpiTap::Init() {
    if ( ndpi_ == nullptr || flow_ != nullptr )
        return;

    flow_ = static_cast<ndpi_flow_struct*>(ndpi_flow_malloc(SIZEOF_FLOW_STRUCT));
    if ( flow_ != nullptr )
        std::memset(flow_, 0, SIZEOF_FLOW_STRUCT);
}

void NdpiTap::TapPacket(const zeek::Packet& pkt, zeek::packet_analysis::PacketAction action,
                        zeek::packet_analysis::SkipReason skip_reason) {
    (void)action;
    (void)skip_reason;

    if ( ndpi_ == nullptr || done_ || flow_ == nullptr || flow_->state == NDPI_STATE_CLASSIFIED )
        return;

    const unsigned char* l3 = nullptr;
    unsigned short l3_len = 0;
    if ( ! GetL3Buffer(pkt, l3, l3_len) )
        return;

    const uint64_t packet_time_ms =
        static_cast<uint64_t>(pkt.ts.tv_sec) * 1000ULL + static_cast<uint64_t>(pkt.ts.tv_usec) / 1000ULL;

    // Let nDPI infer direction from the TCP handshake and ports. Mapping
    // pkt.is_orig here is unreliable during Zeek's TCP role flips.
    ndpi_flow_input_info input_info{};
    input_info.in_pkt_dir = NDPI_IN_PKT_DIR_UNKNOWN;
    input_info.seen_flow_beginning = NDPI_FLOW_BEGINNING_UNKNOWN;

    result_ = ndpi_detection_process_packet(ndpi_, flow_, l3, l3_len, packet_time_ms, &input_info);
    ++packets_;
}

void NdpiTap::Done() {
    if ( done_ )
        return;

    done_ = true;

    if ( flow_ != nullptr && ndpi_ != nullptr && packets_ > 0 && flow_->state != NDPI_STATE_CLASSIFIED )
        result_ = ndpi_detection_giveup(ndpi_, flow_);

    SnapshotResult();
    ReleaseFlow();
}

void NdpiTap::SnapshotResult() {
    if ( ndpi_ != nullptr ) {
        master_ = NameOr(ndpi_get_proto_name(ndpi_, result_.proto.master_protocol), "Unknown");
        app_ = NameOr(ndpi_get_proto_name(ndpi_, result_.proto.app_protocol), "Unknown");
        category_ = NameOr(ndpi_category_get_name(ndpi_, result_.category), "Unspecified");
    }

    if ( flow_ != nullptr ) {
        confidence_ = NameOr(ndpi_confidence_get_name(flow_->confidence), "Unknown");
        guessed_ = flow_->protocol_was_guessed != 0;
    }
}

void NdpiTap::ReleaseFlow() {
    if ( flow_ != nullptr ) {
        ndpi_free_flow(flow_);
        flow_ = nullptr;
    }
}

void NdpiTap::UpdateConnVal(zeek::RecordVal* conn_val) {
    if ( conn_val == nullptr || ! zeek::id::connection )
        return;

    const auto assign_string = [conn_val](const char* field, const std::string& value) {
        const int offset = zeek::id::connection->FieldOffset(field);
        if ( offset >= 0 )
            conn_val->Assign(offset, value);
    };

    assign_string("ndpi_master", master_);
    assign_string("ndpi_app", app_);
    assign_string("ndpi_category", category_);
    assign_string("ndpi_confidence", confidence_);

    const int guessed_offset = zeek::id::connection->FieldOffset("ndpi_guessed");
    if ( guessed_offset >= 0 )
        conn_val->Assign(guessed_offset, guessed_);
}

}  // namespace ndpi_zeek
