#include "Plugin.h"

#include <cstdio>
#include <memory>

#include <ndpi_api.h>

#include "NdpiTap.h"
#include "zeek/Conn.h"
#include "zeek/packet_analysis/protocol/ip/SessionAdapter.h"

namespace ndpi_zeek {

Plugin plugin;

zeek::plugin::Configuration Plugin::Configure() {
    EnableHook(zeek::plugin::HOOK_SETUP_ANALYZER_TREE);

    std::fprintf(stderr, "NDPI::Zeek plugin loaded (nDPI API %u)\n",
                 static_cast<unsigned>(ndpi_get_api_version()));

    zeek::plugin::Configuration config;
    config.name = "NDPI::Zeek";
    config.description = "nDPI per-connection classification (M0)";
    config.version = {0, 1, 0};
    return config;
}

void Plugin::HookSetupAnalyzerTree(zeek::Connection* conn) {
    (void)conn->GetVal();

    auto* adapter = conn->GetSessionAdapter();
    if ( adapter == nullptr )
        return;

    adapter->AddTapAnalyzer(std::make_unique<NdpiTap>());
}

}  // namespace ndpi_zeek
