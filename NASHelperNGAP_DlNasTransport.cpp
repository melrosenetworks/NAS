#include "NASHelperNGAP.hpp"

namespace {

bool dlNasTransportOptionalIsTlv(std::uint8_t iei) {
    switch (iei) {
        case 0x24:
        case 0x37:
        case 0x3A:
            return true;
        default:
            return false;
    }
}

}  // namespace

bool NASHelperNGAP::tryParseDlNasTransportInformationElements(const std::uint8_t* const informationElements,
                                                              const std::size_t informationElementOctetCount,
                                                              DlNasTransportInformationElementsParse& out) {
    out = DlNasTransportInformationElementsParse{};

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

        if (b == 0x12U || b == 0x58U) {
            if (i + 2U > informationElementOctetCount) {
                break;
            }
            DlNasTransportOptionalInformationElement opt{};
            opt.iei = b;
            opt.encoding = DlNasTransportOptionalInformationElement::Encoding::Tv2;
            opt.tv2_value_octet = informationElements[i + 1U];
            out.optionals.push_back(std::move(opt));
            i += 2U;
            continue;
        }

        if (dlNasTransportOptionalIsTlv(b)) {
            if (i + 2U > informationElementOctetCount) {
                break;
            }
            const std::uint8_t len = informationElements[i + 1];
            const std::size_t chunk = 2U + static_cast<std::size_t>(len);
            if (i + chunk > informationElementOctetCount || i + chunk < i) {
                break;
            }
            DlNasTransportOptionalInformationElement opt{};
            opt.iei = b;
            opt.encoding = DlNasTransportOptionalInformationElement::Encoding::Tlv;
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
