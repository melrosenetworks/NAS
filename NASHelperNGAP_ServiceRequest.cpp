#include "NASHelperNGAP.hpp"

namespace {

bool serviceRequestOptionalIsTlvE(std::uint8_t iei) {
    return iei == 0x71U;
}

bool serviceRequestOptionalIsTlv(std::uint8_t iei) {
    switch (iei) {
        case 0x40:
        case 0x50:
        case 0x25:
        case 0x29:
        case 0x28:
            return true;
        default:
            return false;
    }
}

}  // namespace

bool NASHelperNGAP::tryParseServiceRequestInformationElements(const std::uint8_t* const informationElements,
                                                              const std::size_t informationElementOctetCount,
                                                              ServiceRequestInformationElementsParse& out) {
    out = ServiceRequestInformationElementsParse{};

    if (informationElements == nullptr || informationElementOctetCount < 1U + 2U) {
        return false;
    }

    const std::uint8_t ngKsiService = informationElements[0];
    const std::uint16_t tmsiValueLength =
        static_cast<std::uint16_t>((static_cast<unsigned>(informationElements[1]) << 8U) |
                                   static_cast<unsigned>(informationElements[2]));

    const std::size_t mandatoryTotal = 1U + 2U + static_cast<std::size_t>(tmsiValueLength);
    if (mandatoryTotal < 3U || informationElementOctetCount < mandatoryTotal) {
        return false;
    }

    out.mandatory.ngksi_and_service_type_octet = ngKsiService;
    out.mandatory.five_g_s_tmsi_value = informationElements + 3U;
    out.mandatory.five_g_s_tmsi_value_octet_count = static_cast<std::size_t>(tmsiValueLength);
    out.mandatory.mandatory_total_octets = mandatoryTotal;

    std::size_t i = mandatoryTotal;
    while (i < informationElementOctetCount) {
        const std::uint8_t b = informationElements[i];

        if (serviceRequestOptionalIsTlvE(b)) {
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
            ServiceRequestOptionalInformationElement opt{};
            opt.iei = b;
            opt.encoding = ServiceRequestOptionalInformationElement::Encoding::TlvE;
            opt.value.assign(informationElements + i + 3, informationElements + i + 3 + len);
            out.optionals.push_back(std::move(opt));
            i += chunk;
            continue;
        }

        if (serviceRequestOptionalIsTlv(b)) {
            if (i + 2U > informationElementOctetCount) {
                break;
            }
            const std::uint8_t len = informationElements[i + 1];
            const std::size_t chunk = 2U + static_cast<std::size_t>(len);
            if (i + chunk > informationElementOctetCount || i + chunk < i) {
                break;
            }
            ServiceRequestOptionalInformationElement opt{};
            opt.iei = b;
            opt.encoding = ServiceRequestOptionalInformationElement::Encoding::Tlv;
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
