#include "NASHelperS1AP.hpp"

bool NASHelperS1AP::tryParseAuthenticationResponseInformationElements(
    const std::uint8_t* const informationElements,
    const std::size_t informationElementOctetCount,
    AuthenticationResponseInformationElementsParse& out) {
    out = AuthenticationResponseInformationElementsParse{};

    if (informationElements == nullptr || informationElementOctetCount < AuthenticationResponseMandatoryFields::kLvMinTotalOctets) {
        return false;
    }

    const std::uint8_t valueLen = informationElements[0];
    const std::size_t totalLv = 1U + static_cast<std::size_t>(valueLen);
    if (totalLv < AuthenticationResponseMandatoryFields::kLvMinTotalOctets ||
        totalLv > AuthenticationResponseMandatoryFields::kLvMaxTotalOctets) {
        return false;
    }
    if (informationElementOctetCount < totalLv) {
        return false;
    }

    out.mandatory.authentication_response_parameter_value = informationElements + 1U;
    out.mandatory.authentication_response_parameter_value_octet_count = static_cast<std::size_t>(valueLen);
    out.mandatory.mandatory_total_octets = totalLv;
    out.unparsed_begin = informationElements + totalLv;
    out.unparsed_octet_count = informationElementOctetCount - totalLv;
    out.ok = true;
    return true;
}
