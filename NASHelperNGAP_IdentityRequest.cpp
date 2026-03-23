#include "NASHelperNGAP.hpp"

bool NASHelperNGAP::tryParseIdentityRequestInformationElements(const std::uint8_t* const informationElements,
                                                               const std::size_t informationElementOctetCount,
                                                               IdentityRequestInformationElementsParse& out) {
    out = IdentityRequestInformationElementsParse{};

    if (informationElementOctetCount < 1U) {
        return false;
    }
    if (informationElements == nullptr) {
        return false;
    }

    out.identity_type_and_spare_octet = informationElements[0];
    if (informationElementOctetCount > 1U) {
        out.unparsed_begin = informationElements + 1U;
        out.unparsed_octet_count = informationElementOctetCount - 1U;
    }

    out.ok = true;
    return true;
}
