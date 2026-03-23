#include "NASHelperNGAP.hpp"

namespace {

bool ulNasTransportOptionalIsTlv(std::uint8_t iei) {
    switch (iei) {
        case 0x22:
        case 0x25:
        case 0x24:
        case 0x4E:
        case 0x5A:
            return true;
        default:
            return false;
    }
}

/// Type 1 TV: IEI in bits 5–8 for 8-, 9-, A-, F- (request type, payload container information, MA PDU session, release assistance).
bool ulNasTransportOptionalTv1HighNibble(std::uint8_t firstOctet) {
    const unsigned h = firstOctet >> 4U;
    return h == 8U || h == 9U || h == 10U || h == 15U;
}

}  // namespace

bool NASHelperNGAP::tryParseUlNasTransportInformationElements(const std::uint8_t* const informationElements,
                                                              const std::size_t informationElementOctetCount,
                                                              UlNasTransportInformationElementsParse& out) {
    out = UlNasTransportInformationElementsParse{};

    if (informationElements == nullptr || informationElementOctetCount < 1U + 2U) {
        return false;
    }

    const std::uint8_t typeSpare = informationElements[0];
    const std::uint16_t payloadLen =
        static_cast<std::uint16_t>((static_cast<unsigned>(informationElements[1]) << 8U) |
                                   static_cast<unsigned>(informationElements[2]));

    const std::size_t mandatoryTotal = 1U + 2U + static_cast<std::size_t>(payloadLen);
    if (mandatoryTotal < 3U || informationElementOctetCount < mandatoryTotal) {
        return false;
    }

    out.mandatory.payload_container_type_and_spare_octet = typeSpare;
    out.mandatory.payload_container_value = informationElements + 3U;
    out.mandatory.payload_container_value_octet_count = static_cast<std::size_t>(payloadLen);
    out.mandatory.mandatory_total_octets = mandatoryTotal;

    std::size_t i = mandatoryTotal;
    while (i < informationElementOctetCount) {
        const std::uint8_t b = informationElements[i];

        if (b == 0x12U || b == 0x59U) {
            if (i + 2U > informationElementOctetCount) {
                break;
            }
            UlNasTransportOptionalInformationElement opt{};
            opt.iei = b;
            opt.encoding = UlNasTransportOptionalInformationElement::Encoding::Tv2;
            opt.tv2_value_octet = informationElements[i + 1U];
            out.optionals.push_back(std::move(opt));
            i += 2U;
            continue;
        }

        if (ulNasTransportOptionalIsTlv(b)) {
            if (i + 2U > informationElementOctetCount) {
                break;
            }
            const std::uint8_t len = informationElements[i + 1];
            const std::size_t chunk = 2U + static_cast<std::size_t>(len);
            if (i + chunk > informationElementOctetCount || i + chunk < i) {
                break;
            }
            UlNasTransportOptionalInformationElement opt{};
            opt.iei = b;
            opt.encoding = UlNasTransportOptionalInformationElement::Encoding::Tlv;
            opt.value.assign(informationElements + i + 2, informationElements + i + 2 + len);
            out.optionals.push_back(std::move(opt));
            i += chunk;
            continue;
        }

        if (ulNasTransportOptionalTv1HighNibble(b)) {
            UlNasTransportOptionalInformationElement opt{};
            opt.iei = static_cast<std::uint8_t>(b >> 4U);
            opt.encoding = UlNasTransportOptionalInformationElement::Encoding::Tv1;
            opt.tv1_octet = b;
            out.optionals.push_back(std::move(opt));
            i += 1U;
            continue;
        }

        out.unparsed_begin = informationElements + i;
        out.unparsed_octet_count = informationElementOctetCount - i;
        break;
    }

    out.ok = true;
    return true;
}
