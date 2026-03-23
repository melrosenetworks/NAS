#include "NASHelperS1AP.hpp"

#include <utility>

namespace {

bool appendTlvOptionalRange(const std::uint8_t* ie,
                            std::size_t n,
                            std::size_t& i,
                            std::uint8_t expectedIei,
                            std::size_t minTotalOctets,
                            std::size_t maxTotalOctets,
                            NASHelperS1AP::ControlPlaneServiceRequestInformationElementsParse& out) {
    if (i + 2U > n || ie[i] != expectedIei) {
        return false;
    }
    const std::uint8_t len = ie[i + 1];
    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
    if (chunk < minTotalOctets || chunk > maxTotalOctets || i + chunk > n) {
        return false;
    }
    NASHelperS1AP::ControlPlaneServiceRequestOptionalInformationElement opt{};
    opt.iei = expectedIei;
    opt.encoding = NASHelperS1AP::ControlPlaneServiceRequestOptionalInformationElement::Encoding::Tlv;
    opt.value.assign(ie + i + 2U, ie + i + chunk);
    out.optionals.push_back(std::move(opt));
    i += chunk;
    return true;
}

bool appendTlvFixedTotalOptional(const std::uint8_t* ie,
                                 std::size_t n,
                                 std::size_t& i,
                                 std::uint8_t expectedIei,
                                 std::size_t totalOctets,
                                 NASHelperS1AP::ControlPlaneServiceRequestInformationElementsParse& out) {
    if (i + totalOctets > n || ie[i] != expectedIei) {
        return false;
    }
    const std::uint8_t len = ie[i + 1];
    if (2U + static_cast<std::size_t>(len) != totalOctets) {
        return false;
    }
    NASHelperS1AP::ControlPlaneServiceRequestOptionalInformationElement opt{};
    opt.iei = expectedIei;
    opt.encoding = NASHelperS1AP::ControlPlaneServiceRequestOptionalInformationElement::Encoding::Tlv;
    opt.value.assign(ie + i + 2U, ie + i + totalOctets);
    out.optionals.push_back(std::move(opt));
    i += totalOctets;
    return true;
}

bool appendTlvEOptional(const std::uint8_t* ie,
                        std::size_t n,
                        std::size_t& i,
                        std::uint8_t expectedIei,
                        NASHelperS1AP::ControlPlaneServiceRequestInformationElementsParse& out) {
    if (i + 3U > n || ie[i] != expectedIei) {
        return false;
    }
    const std::uint16_t len =
        static_cast<std::uint16_t>((static_cast<unsigned>(ie[i + 1]) << 8U) | static_cast<unsigned>(ie[i + 2]));
    const std::size_t chunk = 3U + static_cast<std::size_t>(len);
    if (chunk < 3U || i + chunk > n || i + chunk < i) {
        return false;
    }
    NASHelperS1AP::ControlPlaneServiceRequestOptionalInformationElement opt{};
    opt.iei = expectedIei;
    opt.encoding = NASHelperS1AP::ControlPlaneServiceRequestOptionalInformationElement::Encoding::TlvE;
    opt.value.assign(ie + i + 3U, ie + i + chunk);
    out.optionals.push_back(std::move(opt));
    i += chunk;
    return true;
}

void appendHalfOctetTvOptional(std::uint8_t b,
                               std::size_t& i,
                               NASHelperS1AP::ControlPlaneServiceRequestInformationElementsParse& out) {
    NASHelperS1AP::ControlPlaneServiceRequestOptionalInformationElement opt{};
    opt.iei = static_cast<std::uint8_t>(b & 0xF0U);
    opt.encoding = NASHelperS1AP::ControlPlaneServiceRequestOptionalInformationElement::Encoding::TvHalfOctetIei;
    opt.tv_half_octet = b;
    out.optionals.push_back(std::move(opt));
    i += 1U;
}

bool isControlPlaneServiceRequestHalfOctetType1Tv(std::uint8_t b) {
    return (b >> 4U) == 0x0DU;
}

}  // namespace

bool NASHelperS1AP::tryParseControlPlaneServiceRequestInformationElements(
    const std::uint8_t* const informationElements,
    const std::size_t informationElementOctetCount,
    ControlPlaneServiceRequestInformationElementsParse& out) {
    out = ControlPlaneServiceRequestInformationElementsParse{};

    if (informationElements == nullptr ||
        informationElementOctetCount < ControlPlaneServiceRequestMandatoryFields::kMandatoryOctetsAfterMessageType) {
        return false;
    }

    out.mandatory.control_plane_service_type_and_nas_key_set_identifier_octet = informationElements[0];
    out.mandatory.mandatory_total_octets = ControlPlaneServiceRequestMandatoryFields::kMandatoryOctetsAfterMessageType;

    std::size_t i = ControlPlaneServiceRequestMandatoryFields::kMandatoryOctetsAfterMessageType;
    while (i < informationElementOctetCount) {
        const std::uint8_t b = informationElements[i];
        bool consumed = false;

        switch (b) {
            case 0x78U:
                consumed = appendTlvEOptional(informationElements, informationElementOctetCount, i, 0x78U, out);
                break;
            case 0x67U:
                consumed = appendTlvOptionalRange(informationElements, informationElementOctetCount, i, 0x67U, 4U, 253U,
                                                  out);
                break;
            case 0x57U:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x57U, 4U, out);
                break;
            case 0x29U:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x29U, 3U, out);
                break;
            case 0x28U:
                consumed = appendTlvOptionalRange(informationElements, informationElementOctetCount, i, 0x28U, 3U, 5U,
                                                  out);
                break;
            default:
                break;
        }

        if (consumed) {
            continue;
        }

        if (isControlPlaneServiceRequestHalfOctetType1Tv(b)) {
            appendHalfOctetTvOptional(b, i, out);
            continue;
        }

        break;
    }

    out.unparsed_begin = informationElements + i;
    out.unparsed_octet_count = informationElementOctetCount - i;
    out.ok = true;
    return true;
}
