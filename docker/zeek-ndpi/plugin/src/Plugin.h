#pragma once

#include "zeek/plugin/Plugin.h"

struct ndpi_detection_module_struct;

namespace ndpi_zeek {

class Plugin final : public zeek::plugin::Plugin {
protected:
    void InitPostScript() override;
    void Done() override;
    void HookSetupAnalyzerTree(zeek::Connection* conn) override;
    zeek::plugin::Configuration Configure() override;

private:
    ndpi_detection_module_struct* ndpi_module_ = nullptr;
};

extern Plugin plugin;

}  // namespace ndpi_zeek
