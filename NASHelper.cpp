#include "NASHelper.hpp"

#include <sstream>
#include <unordered_map>

bool NASHelper::applyMobileIdentifierReplacements(
    std::vector<std::uint8_t>& pdu,
    const std::vector<NasMobileIdentifierOccurrence>& occurrences_from_enumerate,
    const std::vector<NasMobileIdentifierReplacement>& replacements,
    std::string* error_message) {
    std::unordered_map<std::uint64_t, std::pair<std::size_t, std::size_t>> by_id;
    by_id.reserve(occurrences_from_enumerate.size());
    for (const auto& o : occurrences_from_enumerate) {
        by_id[o.occurrence_id] = {o.offset, o.length};
    }

    for (const auto& r : replacements) {
        const auto it = by_id.find(r.occurrence_id);
        if (it == by_id.end()) {
            if (error_message != nullptr) {
                *error_message = "Unknown occurrence_id in replacement list.";
            }
            return false;
        }
        const std::size_t off = it->second.first;
        const std::size_t len = it->second.second;
        if (r.replacement_octets.size() != len) {
            if (error_message != nullptr) {
                std::ostringstream os;
                os << "Replacement length " << r.replacement_octets.size() << " != original span " << len
                   << " for occurrence_id " << r.occurrence_id << ".";
                *error_message = os.str();
            }
            return false;
        }
        if (off > pdu.size() || len > pdu.size() - off) {
            if (error_message != nullptr) {
                *error_message = "Occurrence offset/length out of range for PDU.";
            }
            return false;
        }
        std::copy(r.replacement_octets.begin(), r.replacement_octets.end(), pdu.begin() + static_cast<std::ptrdiff_t>(off));
    }
    return true;
}
