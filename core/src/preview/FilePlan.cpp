#include "preview/FilePlan.hpp"

#include "fs/model/File.hpp"

namespace vh::preview {

contract::PreviewPlan planFor(const fs::model::File& file) {
    return contract::classify(file.name.empty() ? file.path.filename().string() : file.name, file.mime_type);
}

}
