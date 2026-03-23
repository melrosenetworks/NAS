#include "NASHelperS1AP.hpp"

#include <utility>

namespace {

bool appendTlvOptionalRange(const std::uint8_t* ie,
                            std::size_t n,
                            std::size_t& i,
                            std::uint8_t expectedIei,
                            std::size_t minTotalOctets,
                            std::size_t maxTotalOctets,
                            NASHelperS1AP::AttachAcceptInformationElementsParse& out) {
    if (i + 2U > n || ie[i] != expectedIei) {
        return false;
    }
    const std::uint8_t len = ie[i + 1];
    const std::size_t chunk = 2U + static_cast<std::size_t>(len);
    if (chunk < minTotalOctets || chunk > maxTotalOctets || i + chunk > n) {
        return false;
    }
    NASHelperS1AP::AttachAcceptOptionalInformationElement opt{};
    opt.iei = expectedIei;
    opt.encoding = NASHelperS1AP::AttachAcceptOptionalInformationElement::Encoding::Tlv;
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
                                 NASHelperS1AP::AttachAcceptInformationElementsParse& out) {
    if (i + totalOctets > n || ie[i] != expectedIei) {
        return false;
    }
    const std::uint8_t len = ie[i + 1];
    if (2U + static_cast<std::size_t>(len) != totalOctets) {
        return false;
    }
    NASHelperS1AP::AttachAcceptOptionalInformationElement opt{};
    opt.iei = expectedIei;
    opt.encoding = NASHelperS1AP::AttachAcceptOptionalInformationElement::Encoding::Tlv;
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
                           NASHelperS1AP::AttachAcceptInformationElementsParse& out) {
    if (i + totalOctets > n || ie[i] != expectedIei) {
        return false;
    }
    NASHelperS1AP::AttachAcceptOptionalInformationElement opt{};
    opt.iei = expectedIei;
    opt.encoding = NASHelperS1AP::AttachAcceptOptionalInformationElement::Encoding::TvFixed;
    opt.value.assign(ie + i + 1U, ie + i + totalOctets);
    out.optionals.push_back(std::move(opt));
    i += totalOctets;
    return true;
}

bool appendTlvEOptionalRange(const std::uint8_t* ie,
                             std::size_t n,
                             std::size_t& i,
                             std::uint8_t expectedIei,
                             std::size_t minTotalOctets,
                             std::size_t maxTotalOctets,
                             NASHelperS1AP::AttachAcceptInformationElementsParse& out) {
    if (i + 3U > n || ie[i] != expectedIei) {
        return false;
    }
    const std::uint16_t len =
        static_cast<std::uint16_t>((static_cast<unsigned>(ie[i + 1]) << 8U) | static_cast<unsigned>(ie[i + 2]));
    const std::size_t chunk = 3U + static_cast<std::size_t>(len);
    if (chunk < minTotalOctets || chunk > maxTotalOctets || i + chunk > n || i + chunk < i) {
        return false;
    }
    NASHelperS1AP::AttachAcceptOptionalInformationElement opt{};
    opt.iei = expectedIei;
    opt.encoding = NASHelperS1AP::AttachAcceptOptionalInformationElement::Encoding::TlvE;
    opt.value.assign(ie + i + 3U, ie + i + chunk);
    out.optionals.push_back(std::move(opt));
    i += chunk;
    return true;
}

void appendHalfOctetTvOptional(std::uint8_t b,
                               std::size_t& i,
                               NASHelperS1AP::AttachAcceptInformationElementsParse& out) {
    NASHelperS1AP::AttachAcceptOptionalInformationElement opt{};
    opt.iei = static_cast<std::uint8_t>(b & 0xF0U);
    opt.encoding = NASHelperS1AP::AttachAcceptOptionalInformationElement::Encoding::TvHalfOctetIei;
    opt.tv_half_octet = b;
    out.optionals.push_back(std::move(opt));
    i += 1U;
}

/// TS 24.301 type 1 TV: IEI in bits 8-5; table 8.2.1.1 optionals @c F-, @c E-, @c D-, @c C-, @c B-.
bool isAttachAcceptHalfOctetType1Tv(std::uint8_t b) {
    const unsigned h = b >> 4U;
    return h == 0x0FU || h == 0x0EU || h == 0x0DU || h == 0x0CU || h == 0x0BU;
}

}  // namespace

bool NASHelperS1AP::tryParseAttachAcceptInformationElements(const std::uint8_t* const informationElements,
                                                            const std::size_t informationElementOctetCount,
                                                            AttachAcceptInformationElementsParse& out) {
    out = AttachAcceptInformationElementsParse{};

    if (informationElements == nullptr) {
        return false;
    }

    // Minimum mandatory: EPS attach result (1) + GPRS timer 3 (1) + TAI list LV with 6-octet contents (1+6) + ESM
    // LV-E length (2) + zero-length ESM value.
    static constexpr std::size_t kMandatoryMinOctets = 11U;
    if (informationElementOctetCount < kMandatoryMinOctets) {
        return false;
    }

    std::size_t i = 0U;
    out.mandatory.eps_attach_result_and_spare_octet = informationElements[i++];
    out.mandatory.t3412_gprs_timer_3_octet = informationElements[i++];

    const std::uint8_t taiLen = informationElements[i++];
    if (taiLen < AttachAcceptMandatoryFields::kTaiListContentsMinOctets ||
        taiLen > AttachAcceptMandatoryFields::kTaiListContentsMaxOctets ||
        i + static_cast<std::size_t>(taiLen) > informationElementOctetCount) {
        return false;
    }
    out.mandatory.tai_list_value = informationElements + i;
    out.mandatory.tai_list_value_octet_count = static_cast<std::size_t>(taiLen);
    i += static_cast<std::size_t>(taiLen);

    if (i + 2U > informationElementOctetCount) {
        return false;
    }
    const std::uint16_t esmLen = static_cast<std::uint16_t>(
        (static_cast<unsigned>(informationElements[i]) << 8U) | static_cast<unsigned>(informationElements[i + 1]));
    i += 2U;
    if (i + static_cast<std::size_t>(esmLen) > informationElementOctetCount) {
        return false;
    }
    out.mandatory.esm_message_container_value = informationElements + i;
    out.mandatory.esm_message_container_value_octet_count = static_cast<std::size_t>(esmLen);
    i += static_cast<std::size_t>(esmLen);

    out.mandatory.mandatory_total_octets = i;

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
            case 0x66U:
                consumed = appendTlvOptionalRange(informationElements, informationElementOctetCount, i, 0x66U, 3U, 257U,
                                                  out);
                break;
            case 0x7AU:
                consumed = appendTlvEOptionalRange(informationElements, informationElementOctetCount, i, 0x7AU, 7U,
                                                   65538U, out);
                break;
            case 0x7CU:
                consumed = appendTlvEOptionalRange(informationElements, informationElementOctetCount, i, 0x7CU, 35U,
                                                   2291U, out);
                break;
            default:
                break;
        }

        if (consumed) {
            continue;
        }

        if (isAttachAcceptHalfOctetType1Tv(b)) {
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
