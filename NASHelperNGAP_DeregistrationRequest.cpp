#include "NASHelperNGAP.hpp"

bool NASHelperNGAP::tryParseDeregistrationRequestUeOriginatingInformationElements(
    const std::uint8_t* const informationElements,
    const std::size_t informationElementOctetCount,
    DeregistrationRequestUeOriginatingInformationElementsParse& out) {
    out = DeregistrationRequestUeOriginatingInformationElementsParse{};

    if (informationElements == nullptr || informationElementOctetCount < 1U + 2U) {
        return false;
    }

    const std::uint8_t typeNgKsi = informationElements[0];
    const std::uint16_t mobileIdentityValueLength =
        static_cast<std::uint16_t>((static_cast<unsigned>(informationElements[1]) << 8U) |
                                   static_cast<unsigned>(informationElements[2]));

    const std::size_t mandatoryTotal = 1U + 2U + static_cast<std::size_t>(mobileIdentityValueLength);
    if (mandatoryTotal < 3U || informationElementOctetCount < mandatoryTotal) {
        return false;
    }

    out.mandatory.deregistration_type_and_ngksi_octet = typeNgKsi;
    out.mandatory.five_gs_mobile_identity_value = informationElements + 3U;
    out.mandatory.five_gs_mobile_identity_value_octet_count = mobileIdentityValueLength;
    out.mandatory.mandatory_total_octets = mandatoryTotal;

    std::size_t i = mandatoryTotal;
    while (i < informationElementOctetCount) {
        const std::uint8_t b = informationElements[i];

        if (b == 0x71U) {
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
            DeregistrationRequestUeOriginatingOptionalInformationElement opt{};
            opt.iei = b;
            opt.encoding = DeregistrationRequestUeOriginatingOptionalInformationElement::Encoding::TlvE;
            opt.value.assign(informationElements + i + 3, informationElements + i + 3 + len);
            out.optionals.push_back(std::move(opt));
            i += chunk;
            continue;
        }

        if (b == 0x3CU) {
            if (i + 2U > informationElementOctetCount) {
                break;
            }
            const std::uint8_t len = informationElements[i + 1];
            const std::size_t chunk = 2U + static_cast<std::size_t>(len);
            if (i + chunk > informationElementOctetCount || i + chunk < i) {
                break;
            }
            DeregistrationRequestUeOriginatingOptionalInformationElement opt{};
            opt.iei = b;
            opt.encoding = DeregistrationRequestUeOriginatingOptionalInformationElement::Encoding::Tlv;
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
