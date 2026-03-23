#include "NASHelperS1AP.hpp"

bool NASHelperS1AP::tryParseDownlinkGenericNasTransportInformationElements(
    const std::uint8_t* const informationElements,
    const std::size_t informationElementOctetCount,
    DownlinkGenericNasTransportInformationElementsParse& out) {
    out = DownlinkGenericNasTransportInformationElementsParse{};

    if (informationElements == nullptr ||
        informationElementOctetCount <
            1U + DownlinkGenericNasTransportMandatoryFields::kGenericMessageContainerLveMinOctets) {
        return false;
    }

    out.mandatory.generic_message_container_type = informationElements[0];

    const std::uint16_t valueLen = static_cast<std::uint16_t>(
        (static_cast<unsigned>(informationElements[1]) << 8U) | static_cast<unsigned>(informationElements[2]));
    const std::size_t lveOctets = 2U + static_cast<std::size_t>(valueLen);
    if (lveOctets < DownlinkGenericNasTransportMandatoryFields::kGenericMessageContainerLveMinOctets) {
        return false;
    }
    const std::size_t mandatoryTotal = 1U + lveOctets;
    if (mandatoryTotal > informationElementOctetCount) {
        return false;
    }

    out.mandatory.generic_message_container_value = informationElements + 3U;
    out.mandatory.generic_message_container_value_octet_count = static_cast<std::size_t>(valueLen);
    out.mandatory.mandatory_total_octets = mandatoryTotal;

    std::size_t i = mandatoryTotal;
    if (i + 2U <= informationElementOctetCount && informationElements[i] == 0x65U) {
        const std::uint8_t len = informationElements[i + 1];
        const std::size_t chunk = 2U + static_cast<std::size_t>(len);
        if (chunk >= 3U && i + chunk <= informationElementOctetCount) {
            DownlinkGenericNasTransportOptionalInformationElement opt{};
            opt.iei = 0x65U;
            opt.value.assign(informationElements + i + 2U, informationElements + i + chunk);
            out.optionals.push_back(std::move(opt));
            i += chunk;
        }
    }

    out.unparsed_begin = informationElements + i;
    out.unparsed_octet_count = informationElementOctetCount - i;
    out.ok = true;
    return true;
}

bool NASHelperS1AP::tryParseUplinkGenericNasTransportInformationElements(
    const std::uint8_t* const informationElements,
    const std::size_t informationElementOctetCount,
    UplinkGenericNasTransportInformationElementsParse& out) {
    return tryParseDownlinkGenericNasTransportInformationElements(informationElements, informationElementOctetCount, out);
}
