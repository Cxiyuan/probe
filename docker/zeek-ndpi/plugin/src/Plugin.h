#pragma once

#include "zeek/plugin/Plugin.h"

namespace ndpi_zeek {

class Plugin final : public zeek::plugin::Plugin {
protected:
    void HookSetupAnalyzerTree(zeek::Connection* conn) override;
    zeek::plugin::Configuration Configure() override;
};

extern Plugin plugin;

}  // namespace ndpi_zeek
