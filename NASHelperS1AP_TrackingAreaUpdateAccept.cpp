#include "NASHelperS1AP.hpp"

#include <utility>

namespace {

bool appendTlvOptionalRange(const std::uint8_t* ie,
                            std::size_t n,
                            std::size_t& i,
                            std::uint8_t expectedIei,
                            std::size_t minTotalOctets,
                            std::size_t maxTotalOctets,
                            NASHelperS1AP::TrackingAreaUpdateAcceptInformationElementsParse& out) {
    if (i + 2U > n || ie[i] != expectedIei) {
        return false;
    }
    const std::uint8_t len = ie[i + 1];
    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
    if (chunk < minTotalOctets || chunk > maxTotalOctets || i + chunk > n) {
        return false;
    }
    NASHelperS1AP::TrackingAreaUpdateAcceptOptionalInformationElement opt{};
    opt.iei = expectedIei;
    opt.encoding = NASHelperS1AP::TrackingAreaUpdateAcceptOptionalInformationElement::Encoding::Tlv;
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
                                 NASHelperS1AP::TrackingAreaUpdateAcceptInformationElementsParse& out) {
    if (i + totalOctets > n || ie[i] != expectedIei) {
        return false;
    }
    const std::uint8_t len = ie[i + 1];
    if (2U + static_cast<std::size_t>(len) != totalOctets) {
        return false;
    }
    NASHelperS1AP::TrackingAreaUpdateAcceptOptionalInformationElement opt{};
    opt.iei = expectedIei;
    opt.encoding = NASHelperS1AP::TrackingAreaUpdateAcceptOptionalInformationElement::Encoding::Tlv;
    opt.value.assign(ie + i + 2U, ie + i + totalOctets);
    out.optionals.push_back(std::move(opt));
    i += totalOctets;
    return true;
}

bool appendTvFixedOptional(const std::uint8_t* ie,
                           std::size_t n,
                           std::size_t& i,
                           std::uint8_t expectedIei,
                           std::size_t totalOctets,
                           NASHelperS1AP::TrackingAreaUpdateAcceptInformationElementsParse& out) {
    if (i + totalOctets > n || ie[i] != expectedIei) {
        return false;
    }
    NASHelperS1AP::TrackingAreaUpdateAcceptOptionalInformationElement opt{};
    opt.iei = expectedIei;
    opt.encoding = NASHelperS1AP::TrackingAreaUpdateAcceptOptionalInformationElement::Encoding::TvFixed;
    opt.value.assign(ie + i + 1U, ie + i + totalOctets);
    out.optionals.push_back(std::move(opt));
    i += totalOctets;
    return true;
}

bool appendTlvEOptional(const std::uint8_t* ie,
                        std::size_t n,
                        std::size_t& i,
                        NASHelperS1AP::TrackingAreaUpdateAcceptInformationElementsParse& out) {
    if (i + 3U > n || ie[i] != 0x7AU) {
        return false;
    }
    const std::uint16_t len =
        static_cast<std::uint16_t>((static_cast<unsigned>(ie[i + 1]) << 8U) | static_cast<unsigned>(ie[i + 2]));
    const std::size_t chunk = 3U + static_cast<std::size_t>(len);
    if (chunk < 7U || i + chunk > n || i + chunk < i) {
        return false;
    }
    NASHelperS1AP::TrackingAreaUpdateAcceptOptionalInformationElement opt{};
    opt.iei = 0x7AU;
    opt.encoding = NASHelperS1AP::TrackingAreaUpdateAcceptOptionalInformationElement::Encoding::TlvE;
    opt.value.assign(ie + i + 3U, ie + i + chunk);
    out.optionals.push_back(std::move(opt));
    i += chunk;
    return true;
}

void appendHalfOctetTvOptional(std::uint8_t b,
                                 std::size_t& i,
                                 NASHelperS1AP::TrackingAreaUpdateAcceptInformationElementsParse& out) {
    NASHelperS1AP::TrackingAreaUpdateAcceptOptionalInformationElement opt{};
    opt.iei = static_cast<std::uint8_t>(b & 0xF0U);
    opt.encoding = NASHelperS1AP::TrackingAreaUpdateAcceptOptionalInformationElement::Encoding::TvHalfOctetIei;
    opt.tv_half_octet = b;
    out.optionals.push_back(std::move(opt));
    i += 1U;
}

/// TS 24.301 type 1 TV: IEI in bits 8-5; table 8.2.13.1 optionals @c F-, @c E-, @c D-, @c C-, @c B-.
bool isTrackingAreaUpdateAcceptHalfOctetType1Tv(std::uint8_t b) {
    const unsigned h = b >> 4U;
    return h == 0x0FU || h == 0x0EU || h == 0x0DU || h == 0x0CU || h == 0x0BU;
}

}  // namespace

bool NASHelperS1AP::tryParseTrackingAreaUpdateAcceptInformationElements(
    const std::uint8_t* const informationElements,
    const std::size_t informationElementOctetCount,
    TrackingAreaUpdateAcceptInformationElementsParse& out) {
    out = TrackingAreaUpdateAcceptInformationElementsParse{};

    if (informationElements == nullptr ||
        informationElementOctetCount < TrackingAreaUpdateAcceptMandatoryFields::kMandatoryOctetsAfterMessageType) {
        return false;
    }

    out.mandatory.eps_update_result_and_spare_octet = informationElements[0];
    out.mandatory.mandatory_total_octets = TrackingAreaUpdateAcceptMandatoryFields::kMandatoryOctetsAfterMessageType;

    std::size_t i = TrackingAreaUpdateAcceptMandatoryFields::kMandatoryOctetsAfterMessageType;
    while (i < informationElementOctetCount) {
        const std::uint8_t b = informationElements[i];
        bool consumed = false;

        switch (b) {
            case 0x5AU:
                consumed = appendTvFixedOptional(informationElements, informationElementOctetCount, i, 0x5AU, 2U, out);
                break;
            case 0x50U:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x50U, 13U, out);
                break;
            case 0x54U:
                consumed = appendTlvOptionalRange(informationElements, informationElementOctetCount, i, 0x54U, 8U, 98U,
                                                  out);
                break;
            case 0x57U:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x57U, 4U, out);
                break;
            case 0x13U:
                consumed =
                    appendTvFixedOptional(informationElements, informationElementOctetCount, i, 0x13U, 6U, out);
                break;
            case 0x23U:
                consumed = appendTlvOptionalRange(informationElements, informationElementOctetCount, i, 0x23U, 7U, 10U,
                                                  out);
                break;
            case 0x53U:
                consumed = appendTvFixedOptional(informationElements, informationElementOctetCount, i, 0x53U, 2U, out);
                break;
            case 0x17U:
                consumed = appendTvFixedOptional(informationElements, informationElementOctetCount, i, 0x17U, 2U, out);
                break;
            case 0x59U:
                consumed = appendTvFixedOptional(informationElements, informationElementOctetCount, i, 0x59U, 2U, out);
                break;
            case 0x4AU:
                consumed = appendTlvOptionalRange(informationElements, informationElementOctetCount, i, 0x4AU, 5U, 47U,
                                                  out);
                break;
            case 0x34U:
                consumed = appendTlvOptionalRange(informationElements, informationElementOctetCount, i, 0x34U, 5U, 50U,
                                                  out);
                break;
            case 0x64U:
                consumed = appendTlvOptionalRange(informationElements, informationElementOctetCount, i, 0x64U, 3U, 5U,
                                                  out);
                break;
            case 0x5EU:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x5EU, 3U, out);
                break;
            case 0x6AU:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x6AU, 3U, out);
                break;
            case 0x6EU:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x6EU, 3U, out);
                break;
            case 0x68U:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x68U, 4U, out);
                break;
            case 0x65U:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x65U, 4U, out);
                break;
            case 0x6BU:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x6BU, 3U, out);
                break;
            case 0x6CU:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x6CU, 3U, out);
                break;
            case 0x35U:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x35U, 3U, out);
                break;
            case 0x36U:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x36U, 3U, out);
                break;
            case 0x37U:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x37U, 3U, out);
                break;
            case 0x38U:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x38U, 4U, out);
                break;
            case 0x39U:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x39U, 3U, out);
                break;
            case 0x1DU:
                consumed = appendTlvOptionalRange(informationElements, informationElementOctetCount, i, 0x1DU, 8U, 98U,
                                                  out);
                break;
            case 0x1EU:
                consumed = appendTlvOptionalRange(informationElements, informationElementOctetCount, i, 0x1EU, 8U, 98U,
                                                  out);
                break;
            case 0x1FU:
                consumed = appendTlvOptionalRange(informationElements, informationElementOctetCount, i, 0x1FU, 3U, 9U,
                                                  out);
                break;
            case 0x20U:
                consumed = appendTlvOptionalRange(informationElements, informationElementOctetCount, i, 0x20U, 4U, 5U,
                                                  out);
                break;
            case 0x21U:
                consumed = appendTlvOptionalRange(informationElements, informationElementOctetCount, i, 0x21U, 3U, 257U,
                                                  out);
                break;
            case 0x7AU:
                consumed = appendTlvEOptional(informationElements, informationElementOctetCount, i, out);
                break;
            default:
                break;
        }

        if (consumed) {
            continue;
        }

        if (isTrackingAreaUpdateAcceptHalfOctetType1Tv(b)) {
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
