#include "NASHelperS1AP.hpp"

bool NASHelperS1AP::tryParseDetachRequestInformationElements(const std::uint8_t* const informationElements,
                                                             const std::size_t informationElementOctetCount,
                                                             DetachRequestInformationElementsParse& out) {
    out = DetachRequestInformationElementsParse{};

    if (informationElements == nullptr || informationElementOctetCount < 3U) {
        return false;
    }

    std::size_t i = 0U;
    out.mandatory.detach_type_and_nas_key_set_identifier_octet = informationElements[i++];

    const std::uint8_t mobileLen = informationElements[i++];
    const std::size_t lvTotal = 1U + static_cast<std::size_t>(mobileLen);
    if (lvTotal < DetachRequestMandatoryFields::kEpsMobileIdentityLvMinTotalOctets ||
        lvTotal > DetachRequestMandatoryFields::kEpsMobileIdentityLvMaxTotalOctets) {
        return false;
    }
    if (i + static_cast<std::size_t>(mobileLen) > informationElementOctetCount) {
        return false;
    }

    out.mandatory.eps_mobile_identity_value = informationElements + i;
    out.mandatory.eps_mobile_identity_value_octet_count = static_cast<std::size_t>(mobileLen);
    i += static_cast<std::size_t>(mobileLen);

    out.mandatory.mandatory_total_octets = i;
    out.unparsed_begin = informationElements + i;
    out.unparsed_octet_count = informationElementOctetCount - i;
    out.ok = true;
    return true;
}
