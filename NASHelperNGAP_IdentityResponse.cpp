#include "NASHelperNGAP.hpp"

bool NASHelperNGAP::tryParseIdentityResponseInformationElements(const std::uint8_t* const informationElements,
                                                                const std::size_t informationElementOctetCount,
                                                                IdentityResponseInformationElementsParse& out) {
    out = IdentityResponseInformationElementsParse{};

    if (informationElements == nullptr || informationElementOctetCount < 2U) {
        return false;
    }

    const std::uint16_t valueLength =
        static_cast<std::uint16_t>((static_cast<unsigned>(informationElements[0]) << 8U) |
                                   static_cast<unsigned>(informationElements[1]));

    const std::size_t mandatoryTotal = 2U + static_cast<std::size_t>(valueLength);
    if (valueLength == 0U || mandatoryTotal < 3U || informationElementOctetCount < mandatoryTotal) {
        return false;
    }

    out.mobile_identity_value = informationElements + 2U;
    out.mobile_identity_value_octet_count = static_cast<std::size_t>(valueLength);
    out.mandatory_total_octets = mandatoryTotal;

    if (informationElementOctetCount > mandatoryTotal) {
        out.unparsed_begin = informationElements + mandatoryTotal;
        out.unparsed_octet_count = informationElementOctetCount - mandatoryTotal;
    }

    out.ok = true;
    return true;
}
