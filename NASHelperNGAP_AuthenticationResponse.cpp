#include "NASHelperNGAP.hpp"

namespace {

/// TLV authentication response parameter (IEI 0x2D): 1 + 1 + 16 octets per TS 24.501.
constexpr std::uint8_t kAuthenticationResponseParameterValueOctets = 16U;

}  // namespace

bool NASHelperNGAP::tryParseAuthenticationResponseInformationElements(const std::uint8_t* const informationElements,
                                                                    const std::size_t informationElementOctetCount,
                                                                    AuthenticationResponseInformationElementsParse& out) {
    out = AuthenticationResponseInformationElementsParse{};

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

        if (b == 0x78U) {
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
            AuthenticationResponseOptionalInformationElement opt{};
            opt.iei = b;
            opt.encoding = AuthenticationResponseOptionalInformationElement::Encoding::TlvE;
            opt.value.assign(informationElements + i + 3, informationElements + i + 3 + len);
            out.optionals.push_back(std::move(opt));
            i += chunk;
            continue;
        }

        if (b == 0x2DU) {
            if (i + 2U > informationElementOctetCount) {
                break;
            }
            const std::uint8_t len = informationElements[i + 1];
            if (len != kAuthenticationResponseParameterValueOctets) {
                out.unparsed_begin = informationElements + i;
                out.unparsed_octet_count = informationElementOctetCount - i;
                break;
            }
            const std::size_t chunk = 2U + static_cast<std::size_t>(len);
            if (i + chunk > informationElementOctetCount || i + chunk < i) {
                break;
            }
            AuthenticationResponseOptionalInformationElement opt{};
            opt.iei = b;
            opt.encoding = AuthenticationResponseOptionalInformationElement::Encoding::Tlv;
            opt.value.assign(informationElements + i + 2, informationElements + i + 2 + len);
            out.optionals.push_back(std::move(opt));
            i += chunk;
            continue;
        }

        out.unparsed_begin = informationElements + i;
        out.unparsed_octet_count = informationElementOctetCount - i;
        break;
    }

    if (i < informationElementOctetCount && out.unparsed_begin == nullptr) {
        out.unparsed_begin = informationElements + i;
        out.unparsed_octet_count = informationElementOctetCount - i;
    }

    out.ok = true;
    return true;
}
