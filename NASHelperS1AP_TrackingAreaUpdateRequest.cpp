#include "NASHelperS1AP.hpp"

#include <utility>

namespace {

bool appendTlvOptionalRange(const std::uint8_t* ie,
                            std::size_t n,
                            std::size_t& i,
                            std::uint8_t expectedIei,
                            std::size_t minTotalOctets,
                            std::size_t maxTotalOctets,
                            NASHelperS1AP::TrackingAreaUpdateRequestInformationElementsParse& out) {
    if (i + 2U > n || ie[i] != expectedIei) {
        return false;
    }
    const std::uint8_t len = ie[i + 1];
    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
    if (chunk < minTotalOctets || chunk > maxTotalOctets || i + chunk > n) {
        return false;
    }
    NASHelperS1AP::TrackingAreaUpdateRequestOptionalInformationElement opt{};
    opt.iei = expectedIei;
    opt.encoding = NASHelperS1AP::TrackingAreaUpdateRequestOptionalInformationElement::Encoding::Tlv;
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
                                 NASHelperS1AP::TrackingAreaUpdateRequestInformationElementsParse& out) {
    if (i + totalOctets > n || ie[i] != expectedIei) {
        return false;
    }
    const std::uint8_t len = ie[i + 1];
    if (2U + static_cast<std::size_t>(len) != totalOctets) {
        return false;
    }
    NASHelperS1AP::TrackingAreaUpdateRequestOptionalInformationElement opt{};
    opt.iei = expectedIei;
    opt.encoding = NASHelperS1AP::TrackingAreaUpdateRequestOptionalInformationElement::Encoding::Tlv;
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
                           NASHelperS1AP::TrackingAreaUpdateRequestInformationElementsParse& out) {
    if (i + totalOctets > n || ie[i] != expectedIei) {
        return false;
    }
    NASHelperS1AP::TrackingAreaUpdateRequestOptionalInformationElement opt{};
    opt.iei = expectedIei;
    opt.encoding = NASHelperS1AP::TrackingAreaUpdateRequestOptionalInformationElement::Encoding::TvFixed;
    if (totalOctets > 1U) {
        opt.value.assign(ie + i + 1U, ie + i + totalOctets);
    }
    out.optionals.push_back(std::move(opt));
    i += totalOctets;
    return true;
}

void appendHalfOctetTvOptional(std::uint8_t b,
                               std::size_t& i,
                               NASHelperS1AP::TrackingAreaUpdateRequestInformationElementsParse& out) {
    NASHelperS1AP::TrackingAreaUpdateRequestOptionalInformationElement opt{};
    opt.iei = static_cast<std::uint8_t>(b & 0xF0U);
    opt.encoding = NASHelperS1AP::TrackingAreaUpdateRequestOptionalInformationElement::Encoding::TvHalfOctetIei;
    opt.tv_half_octet = b;
    out.optionals.push_back(std::move(opt));
    i += 1U;
}

/// TS 24.301 type 1 TV: IEI in bits 8-5; table 8.2.12.1 optionals @c 8-, @c 9-, @c A-, @c B-, @c C-, @c D-, @c E-, @c F-.
bool isTrackingAreaUpdateRequestHalfOctetType1Tv(std::uint8_t b) {
    const unsigned h = b >> 4U;
    return h >= 0x08U && h <= 0x0FU;
}

}  // namespace

bool NASHelperS1AP::tryParseTrackingAreaUpdateRequestInformationElements(
    const std::uint8_t* const informationElements,
    const std::size_t informationElementOctetCount,
    TrackingAreaUpdateRequestInformationElementsParse& out) {
    out = TrackingAreaUpdateRequestInformationElementsParse{};

    if (informationElements == nullptr ||
        informationElementOctetCount <
            1U + TrackingAreaUpdateRequestMandatoryFields::kOldGutiLvTotalOctets) {
        return false;
    }

    out.mandatory.eps_update_type_and_nas_key_set_identifier_octet = informationElements[0];

    const std::uint8_t gutiLen = informationElements[1];
    if (gutiLen + 1U != TrackingAreaUpdateRequestMandatoryFields::kOldGutiLvTotalOctets) {
        return false;
    }

    out.mandatory.old_guti_eps_mobile_identity_value = informationElements + 2U;
    out.mandatory.old_guti_eps_mobile_identity_value_octet_count = static_cast<std::size_t>(gutiLen);
    out.mandatory.mandatory_total_octets = 1U + TrackingAreaUpdateRequestMandatoryFields::kOldGutiLvTotalOctets;

    std::size_t i = out.mandatory.mandatory_total_octets;
    while (i < informationElementOctetCount) {
        const std::uint8_t b = informationElements[i];
        bool consumed = false;

        switch (b) {
            case 0x19U:
                consumed = appendTvFixedOptional(informationElements, informationElementOctetCount, i, 0x19U, 4U, out);
                break;
            case 0x50U:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x50U, 13U, out);
                break;
            case 0x55U:
                consumed = appendTvFixedOptional(informationElements, informationElementOctetCount, i, 0x55U, 5U, out);
                break;
            case 0x58U:
                consumed = appendTlvOptionalRange(informationElements, informationElementOctetCount, i, 0x58U, 4U, 15U,
                                                  out);
                break;
            case 0x52U:
                consumed = appendTvFixedOptional(informationElements, informationElementOctetCount, i, 0x52U, 6U, out);
                break;
            case 0x5CU:
                consumed = appendTvFixedOptional(informationElements, informationElementOctetCount, i, 0x5CU, 3U, out);
                break;
            case 0x57U:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x57U, 4U, out);
                break;
            case 0x31U:
                consumed = appendTlvOptionalRange(informationElements, informationElementOctetCount, i, 0x31U, 4U, 10U,
                                                  out);
                break;
            case 0x13U:
                consumed = appendTvFixedOptional(informationElements, informationElementOctetCount, i, 0x13U, 6U, out);
                break;
            case 0x11U:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x11U, 5U, out);
                break;
            case 0x20U:
                consumed = appendTlvOptionalRange(informationElements, informationElementOctetCount, i, 0x20U, 2U, 34U,
                                                  out);
                break;
            case 0x40U:
                consumed = appendTlvOptionalRange(informationElements, informationElementOctetCount, i, 0x40U, 5U, 257U,
                                                  out);
                break;
            case 0x5DU:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x5DU, 3U, out);
                break;
            case 0x10U:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x10U, 4U, out);
                break;
            case 0x6EU:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x6EU, 3U, out);
                break;
            case 0x6FU:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x6FU, 6U, out);
                break;
            case 0x6DU:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x6DU, 3U, out);
                break;
            case 0x17U:
                consumed = appendTvFixedOptional(informationElements, informationElementOctetCount, i, 0x17U, 2U, out);
                break;
            case 0x32U:
                consumed = appendTlvOptionalRange(informationElements, informationElementOctetCount, i, 0x32U, 3U, 15U,
                                                  out);
                break;
            case 0x34U:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x34U, 3U, out);
                break;
            case 0x35U:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x35U, 3U, out);
                break;
            case 0x36U:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x36U, 3U, out);
                break;
            case 0x38U:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x38U, 4U, out);
                break;
            case 0x29U:
                consumed =
                    appendTlvFixedTotalOptional(informationElements, informationElementOctetCount, i, 0x29U, 3U, out);
                break;
            case 0x28U:
                consumed = appendTlvOptionalRange(informationElements, informationElementOctetCount, i, 0x28U, 3U, 5U,
                                                  out);
                break;
            case 0x30U:
                consumed = appendTlvOptionalRange(informationElements, informationElementOctetCount, i, 0x30U, 3U, 9U,
                                                  out);
                break;
            default:
                break;
        }

        if (consumed) {
            continue;
        }

        if (isTrackingAreaUpdateRequestHalfOctetType1Tv(b)) {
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
