#pragma once

#include <yaml-cpp/yaml.h>

#include <functional>
#include <string>
#include <vector>

// Walking every setting of config.yaml (config::writableSections), for tests that hold for all of them.
namespace vh::test::config_leaves {

// Every scalar and list the daemon may write, by path.
inline void eachLeaf(const YAML::Node& node, const std::vector<std::string>& path,
                     const std::function<void(const std::vector<std::string>&, const YAML::Node&)>& visit) {
    if (!node.IsMap()) return visit(path, node);
    for (const auto& entry : node) {
        auto next = path;
        next.push_back(entry.first.Scalar());
        eachLeaf(entry.second, next, visit);
    }
}

// Another valid-looking value of the same kind.
inline YAML::Node other(const YAML::Node& value) {
    if (value.IsNull()) return YAML::Node("sovereign");
    if (value.IsSequence()) return YAML::Load("[one, two]");
    const auto text = value.Scalar();
    if (text == "true" || text == "false") return YAML::Node(text == "true" ? "false" : "true");
    try {
        std::size_t used = 0;
        const auto number = std::stoll(text, &used);
        if (used == text.size()) return YAML::Node(number + 1);
    } catch (const std::exception&) {
    }
    return YAML::Node("another");
}

}
