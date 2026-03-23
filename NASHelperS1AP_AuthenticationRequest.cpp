#include "NASHelperS1AP.hpp"

bool NASHelperS1AP::tryParseAuthenticationRequestInformationElements(
    const std::uint8_t* const informationElements,
    const std::size_t informationElementOctetCount,
    AuthenticationRequestInformationElementsParse& out) {
    out = AuthenticationRequestInformationElementsParse{};

    constexpr std::size_t kRandOctets = AuthenticationRequestMandatoryFields::kAuthenticationParameterRandOctets;
    if (informationElements == nullptr || informationElementOctetCount < 1U + kRandOctets + 1U) {
        return false;
    }

    std::size_t i = 0U;
    out.mandatory.nas_key_set_identifier_asme_and_spare_octet = informationElements[i++];

    out.mandatory.authentication_parameter_rand = informationElements + i;
    i += kRandOctets;
    if (i >= informationElementOctetCount) {
        return false;
    }

    const std::uint8_t autnLen = informationElements[i++];
    if (i + static_cast<std::size_t>(autnLen) > informationElementOctetCount) {
        return false;
    }

    out.mandatory.authentication_parameter_autn_value = informationElements + i;
    out.mandatory.authentication_parameter_autn_value_octet_count = static_cast<std::size_t>(autnLen);
    i += static_cast<std::size_t>(autnLen);

    out.mandatory.mandatory_total_octets = i;
    out.unparsed_begin = informationElements + i;
    out.unparsed_octet_count = informationElementOctetCount - i;
    out.ok = true;
    return true;
}
