#include "NASHelperNGAP.hpp"

namespace {

bool securityModeCompleteOptionalIsTlvE(std::uint8_t iei) {
    switch (iei) {
        case 0x77:
        case 0x71:
        case 0x78:
            return true;
        default:
            return false;
    }
}

}  // namespace

bool NASHelperNGAP::tryParseSecurityModeCompleteInformationElements(const std::uint8_t* const informationElements,
                                                                    const std::size_t informationElementOctetCount,
                                                                    SecurityModeCompleteInformationElementsParse& out) {
    out = SecurityModeCompleteInformationElementsParse{};

    if (informationElementOctetCount == 0U) {
        out.ok = true;
        return true;
    }
    if (informationElements == nullptr) {
        return false;
    }

    std::size_t i = 0U;
    while (i < informationElementOctetCount) {
        const std::uint8_t b = informationElements[i];

        if (!securityModeCompleteOptionalIsTlvE(b)) {
            out.unparsed_begin = informationElements + i;
            out.unparsed_octet_count = informationElementOctetCount - i;
            break;
        }

        if (i + 3U > informationElementOctetCount) {
            break;
        }
        const std::uint16_t len =
            static_cast<std::uint16_t>((static_cast<unsigned>(informationElements[i + 1]) << 8U) |
                                       static_cast<unsigned>(informationElements[i + 2]));
        const std::size_t chunk = 3U + static_cast<std::size_t>(len);
        if (i + chunk > informationElementOctetCount || i + chunk < i) {
            break;
        }
        SecurityModeCompleteOptionalInformationElement opt{};
        opt.iei = b;
        opt.value.assign(informationElements + i + 3, informationElements + i + 3 + len);
        out.optionals.push_back(std::move(opt));
        i += chunk;
    }

    if (i < informationElementOctetCount && out.unparsed_begin == nullptr) {
        out.unparsed_begin = informationElements + i;
        out.unparsed_octet_count = informationElementOctetCount - i;
    }

    out.ok = true;
    return true;
}
