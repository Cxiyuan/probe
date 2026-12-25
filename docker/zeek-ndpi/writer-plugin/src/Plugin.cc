#include "Plugin.h"

#include <cstdio>

#include "zeek/logging/Component.h"

#include "ProbeUdsWriter.h"

namespace probe_uds {

Plugin plugin;

zeek::plugin::Configuration Plugin::Configure() {
    AddComponent(
        new zeek::logging::Component("PROBE_UDS", &ProbeUdsWriter::Instantiate));

    zeek::plugin::Configuration config;
    config.name = "PROBE::UDSWriter";
    config.description = "SPK-01 Zeek log writer over a Unix domain socket";
    config.version = {0, 1, 0};
    return config;
}

void Plugin::InitPostScript() {
    zeek::plugin::Plugin::InitPostScript();
    std::fprintf(stderr, "PROBE::UDSWriter plugin loaded (Log::WRITER_PROBE_UDS)\n");
}

}  // namespace probe_uds
