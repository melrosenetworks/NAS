#include "NASHelperNGAP.hpp"

namespace {

constexpr std::size_t kAuthenticationParameterRandInformationElementOctets = 17U;

}  // namespace

bool NASHelperNGAP::tryParseAuthenticationRequestInformationElements(const std::uint8_t* const informationElements,
                                                                     const std::size_t informationElementOctetCount,
                                                                     AuthenticationRequestInformationElementsParse& out) {
    out = AuthenticationRequestInformationElementsParse{};

    if (informationElements == nullptr || informationElementOctetCount < 3U) {
        return false;
    }

    const std::uint8_t abbaLen = informationElements[1];
    if (abbaLen < 2U) {
        return false;
    }

    const std::size_t mandatoryTotal = 1U + 1U + static_cast<std::size_t>(abbaLen);
    if (informationElementOctetCount < mandatoryTotal) {
        return false;
    }

    out.mandatory.ngksi_and_spare_octet = informationElements[0];
    out.mandatory.abba_value = informationElements + 2U;
    out.mandatory.abba_value_octet_count = static_cast<std::size_t>(abbaLen);
    out.mandatory.mandatory_total_octets = mandatoryTotal;

    std::size_t i = mandatoryTotal;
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
            AuthenticationRequestOptionalInformationElement opt{};
            opt.iei = b;
            opt.encoding = AuthenticationRequestOptionalInformationElement::Encoding::TlvE;
            opt.value.assign(informationElements + i + 3, informationElements + i + 3 + len);
            out.optionals.push_back(std::move(opt));
            i += chunk;
            continue;
        }

        if (b == 0x21U) {
            if (i + kAuthenticationParameterRandInformationElementOctets > informationElementOctetCount) {
                break;
            }
            AuthenticationRequestOptionalInformationElement opt{};
            opt.iei = b;
            opt.encoding = AuthenticationRequestOptionalInformationElement::Encoding::TvRand;
            opt.value.assign(informationElements + i + 1,
                             informationElements + i + kAuthenticationParameterRandInformationElementOctets);
            out.optionals.push_back(std::move(opt));
            i += kAuthenticationParameterRandInformationElementOctets;
            continue;
        }

        if (b == 0x20U) {
            if (i + 2U > informationElementOctetCount) {
                break;
            }
            const std::uint8_t len = informationElements[i + 1];
            const std::size_t chunk = 2U + static_cast<std::size_t>(len);
            if (i + chunk > informationElementOctetCount || i + chunk < i) {
                break;
            }
            AuthenticationRequestOptionalInformationElement opt{};
            opt.iei = b;
            opt.encoding = AuthenticationRequestOptionalInformationElement::Encoding::Tlv;
            opt.value.assign(informationElements + i + 2, informationElements + i + 2 + len);
            out.optionals.push_back(std::move(opt));
            i += chunk;
            continue;
        }

        out.unparsed_begin = informationElements + i;
        out.unparsed_octet_count = informationElementOctetCount - i;
        break;
    }

    out.ok = true;
    return true;
}
