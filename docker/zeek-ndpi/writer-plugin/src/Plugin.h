#pragma once

#include "zeek/plugin/Plugin.h"

namespace probe_uds {

class Plugin final : public zeek::plugin::Plugin {
protected:
    zeek::plugin::Configuration Configure() override;
    void InitPostScript() override;
};

extern Plugin plugin;

}  // namespace probe_uds
