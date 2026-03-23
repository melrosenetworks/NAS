#include "NASHelperS1AP.hpp"

bool NASHelperS1AP::tryParseIdentityResponseInformationElements(const std::uint8_t* const informationElements,
                                                                const std::size_t informationElementOctetCount,
                                                                IdentityResponseInformationElementsParse& out) {
    out = IdentityResponseInformationElementsParse{};

    if (informationElements == nullptr ||
        informationElementOctetCount < IdentityResponseInformationElementsParse::kMobileIdentityLvMinTotalOctets) {
        return false;
    }

    const std::uint8_t valueLen = informationElements[0];
    const std::size_t totalLv = 1U + static_cast<std::size_t>(valueLen);
    if (totalLv < IdentityResponseInformationElementsParse::kMobileIdentityLvMinTotalOctets ||
        totalLv > IdentityResponseInformationElementsParse::kMobileIdentityLvMaxTotalOctets) {
        return false;
    }
    if (informationElementOctetCount < totalLv) {
        return false;
    }

    out.mandatory_total_octets = totalLv;
    out.mobile_identity_value = informationElements + 1U;
    out.mobile_identity_value_octet_count = static_cast<std::size_t>(valueLen);
    out.unparsed_begin = informationElements + totalLv;
    out.unparsed_octet_count = informationElementOctetCount - totalLv;
    out.ok = true;
    return true;
}
